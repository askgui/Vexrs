---
name: vexrs-add-service
description: Criar ou alterar um serviço RPC Vexrs garantindo política explícita no `.proto`, handler fino com `RequestExt`/`TenantScope`, erros tipados com `#[derive(VexrsError)]` e hooks `@vexrs/react`.
---

# Vexrs: Adicionar ou Alterar Serviço

Consulte `proto/vexrs/policy/v1/policy.proto` no próprio projeto para ver os campos e enums disponíveis. Nunca assuma permissões implícitas nem duplique regras de acesso fora do `.proto`.

## Regras Invioláveis

- Todo serviço declara `option (vexrs.policy.v1.service)` com `surface` (`API`, `PORTAL`, `ADMIN`, `INTERNAL`) e `default_scope`.
- Todo método declara `option (vexrs.policy.v1.method)` sem valores `UNSPECIFIED`:
  - `auth: REQUIRED` exige `min_role` (`MEMBER`, `ADMIN_ROLE`, `PLATFORM_ADMIN`), `scope` efetivo e `api_key` (`ALLOWED` ou `DENIED`). `read_only: true` nunca dispensa `min_role`.
  - `PLATFORM_ADMIN` é restrito exclusivamente à superfície `ADMIN` (e obrigatório nela).
  - `api_key: ALLOWED` só é válido no escopo `TENANT`.
  - `auth: ANONYMOUS` exige `scope: NONE`, `rate` configurado e é proibido na superfície `INTERNAL`.
  - Métodos streaming não podem definir `idempotent: true`.
- Mensagens de requisição autenticadas **nunca** declaram `tenant_id`, `organization_id`, `org_id`, `user_id` ou `actor_id` como campo comum. Para alvo legítimo de operação, use outro nome (ex.: `target_user_id`) ou anote o campo com `[(vexrs.policy.v1.field) = { target: true, reason: "..." }]` (lembrando que `user_id` alvo exige `min_role >= ADMIN_ROLE`, e `tenant_id`/`organization_id` alvo só na superfície `ADMIN`).

## Fluxo Obrigatório

1. **Gerar ou atualizar o contrato `.proto`:**
   - Entre na raiz do app (`cd <app>`) e execute `vexrs new service <nome> --surface <api|portal|admin|internal>` (use `--no-web` se o projeto não tiver `web/`).
   - O gerador cria o `.proto` com `UNSPECIFIED` intencionalmente para forçar revisão. Preencha `service` e `method` no pacote `<app>.<superfície>.<feature>.v1`.
2. **Implementar domínio, erros e handler fino:**
   - Erros em `server/src/services/<feature>/error.rs` devem usar `#[derive(VexrsError)]` com `#[code(...)]` e `#[public("...")]` estático (exceto `#[code(Internal)]`). Use `#[origin("dominio.regra")]` em negações de negócio para diagnóstico nos testes.
   - O handler em `server/src/services/<feature>/service.rs` extrai identidade e escopo apenas via `RequestExt` (`request.tenant_scope()?`, `request.tenant()?`, `request.organization()?`, `request.actor()?`, `request.authorized_state()?`) e repassa o escopo tipado ao domínio/store.
   - Confira se o serviço foi registrado em `server/src/services/mod.rs`, `Vexrs::builder().service_name(...)` e `build_grpc_routes` em `server/src/lib.rs`.
3. **Frontend TypeScript/React (quando `web/` existir):**
   - Rode `vexrs gen` para validar o descriptor e gerar tipos em `web/src/gen/`.
   - Consuma as operações pelos hooks gerados em `web/src/hooks/` usando `@vexrs/react` (`useQuery`, `useMutation`) e o transporte de `web/src/transport.ts` (`@vexrs/client`). Nunca faça `fetch`/`axios` direto para dados de negócio.
4. **Verificação final (árbitro obrigatório):**
   - Execute `vexrs check --report`, `vexrs explain <Servico>/<Metodo> --as MEMBER --scope TENANT`, `cargo test --workspace`, e quando aplicável `buf lint` e `pnpm --dir web typecheck`.
   - Só conclua quando todas as verificações passarem sem suprimir invariantes nem usar `#[allow]`.
