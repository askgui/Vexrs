# Skills oficiais do Vexrs (`ADR-021`)

Pacote opcional de instruções para agentes de IA, organizado por fluxo de trabalho (spec §14.1).

> **Regra fundamental:** o framework (`vexrs check`, `vexrs-build`, `VexrsGateLayer`, `TestApp::sweep_policy`) é a autoridade de segurança. Skills são orientação e **nunca** duplicam as regras de [`CONVENTIONS.md`](../CONVENTIONS.md).

## Skills disponíveis

- [`vexrs-add-service`](vexrs-add-service/SKILL.md): criar ou alterar um serviço RPC seguindo contrato, política no `.proto`, handler fino e `TenantScope`.
- [`vexrs-security-review`](vexrs-security-review/SKILL.md): auditar diffs contra [`CONVENTIONS.md`](../CONVENTIONS.md) e a matriz gerada por `vexrs check --report`.
- [`vexrs-write-security-tests`](vexrs-write-security-tests/SKILL.md): cobrir serviços com varredura (`sweep_policy`), negações de papel/escopo/API key, isolamento entre tenants e verificação de eventos/erros.
