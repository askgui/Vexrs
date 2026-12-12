# Skills oficiais do Vexrs (`ADR-021`)

Pacote de instruções autocontidas para agentes de IA, organizado por fluxo de trabalho e distribuído automaticamente em `.agents/skills/` ao rodar `vexrs new app` (ou via `vexrs skills init` / `vexrs skills update`).

> **Regra fundamental:** o framework (`vexrs check`, `vexrs-build`, `Vexrs::builder().build()`, `VexrsGateLayer`, `TestApp::sweep`, `vexrs diff`) é a autoridade final de segurança. Skills são orientação operacional e nunca substituem a execução dos verificadores automatizados.

## Skills disponíveis

- [`vexrs-setup`](vexrs-setup/SKILL.md): pré-requisitos (`protoc`), `vexrs doctor`, `vexrs new app`, wiring de `tonic` + `VexrsGateLayer` + `Authenticator`/`ContextResolver` e stores multi-instância.
- [`vexrs-add-service`](vexrs-add-service/SKILL.md): criar ou alterar um serviço RPC seguindo contrato `.proto`, política explícita, handler fino com `RequestExt`, `VexrsError` e hooks `@vexrs/react`.
- [`vexrs-write-security-tests`](vexrs-write-security-tests/SKILL.md): cobrir serviços com `TestApp::sweep`, `TestApp::prove_isolation`, monotonicidade, mutação e checagem de eventos/erros.
- [`vexrs-security-review`](vexrs-security-review/SKILL.md): auditar diffs contra `vexrs check --report`, `vexrs explain` e garantias de protocolo/isolamento.
- [`vexrs-cedar-policies`](vexrs-cedar-policies/SKILL.md): uso opt-in de `vexrs-cedar`, `vexrs gen --cedar-schema`, `.cedar` e `ENGINE_GATE`/`ENGINE_RESOURCE`.
- [`vexrs-persistence-outbox`](vexrs-persistence-outbox/SKILL.md): `TenantScope`, `vexrs-store-postgres` (RLS), `vexrs-store-redis` e `vexrs-outbox` / `JobContext`.
- [`vexrs-ci-diff`](vexrs-ci-diff/SKILL.md): `vexrs diff` e `.vexrs/waivers.toml` como gate de segurança em PRs.
- [`vexrs-load-test`](vexrs-load-test/SKILL.md): `vexrs loadtest` (`init`, `plan`, `run`): personas, jornadas, rate limit da política, isolamento entre tenants e idempotência sob concorrência.
