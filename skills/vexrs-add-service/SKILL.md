---
name: vexrs-add-service
description: Criar ou alterar um serviço RPC Vexrs garantindo política explícita no `.proto`, handler fino com `RequestExt`/`TenantScope`, erros tipados com `#[derive(VexrsError)]` e cliente via `@vexrs/react`.
---

# Vexrs: Adicionar ou alterar serviço

Antes de editar código, leia [`CONVENTIONS.md`](../../CONVENTIONS.md) (regras `DEVE` / `NÃO DEVE` e checklist de feature). Não assuma permissões implícitas nem duplique regras fora do `.proto`.

## Fluxo obrigatório

1. **Gerar ou atualizar o contrato `.proto`:**
   - Para serviço novo, prefira `vexrs new service <nome> --surface <api|portal|admin|internal>` (gera `TODO`s explícitos com `UNSPECIFIED`, forçando decisão intencional).
   - Preencha `vexrs.policy.v1.service` e `vexrs.policy.v1.method` conforme [referência de política](../../docs/architecture/policy-reference.md) sem valores `UNSPECIFIED`.
   - Nunca adicione campos de identidade/escopo do chamador no corpo autenticado; se houver alvo legítimo, aplique as regras de campo `target` descritas em [`CONVENTIONS.md`](../../CONVENTIONS.md).
2. **Implementar domínio, erros e handler fino:**
   - Erros do módulo devem derivar `#[derive(VexrsError)]` com `#[code(...)]` e `#[public("...")]` estático (salvo `#[code(Internal)]`).
   - O handler extrai identidade e escopo apenas via `RequestExt` (`request.tenant_scope()?`, `request.tenant()?`, `request.organization()?`, `request.actor()?`) e passa o escopo diretamente para o domínio/store (`vexrs-store`).
   - Registre o serviço no `Vexrs::builder().service_name(...)`.
3. **Frontend TypeScript/React:**
   - Rode `vexrs gen` e consuma os hooks por `@vexrs/react` (`useQuery`, `useMutation`) e transporte `@vexrs/client`.
4. **Verificação final (árbitro obrigatório):**
   - Execute `vexrs check`, `vexrs check --report`, `buf lint` (quando disponível), `cargo test --workspace` e `pnpm -r typecheck`.
   - Só considere a tarefa concluída quando todos os comandos passarem sem suprimir invariantes nem usar `#[allow]`.
