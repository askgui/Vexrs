# ADR 015: Exceções da invariante I7 (`target` com `reason`)

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
A invariante I7 bloqueia nomes como `tenant_id`, `organization_id` e `user_id` em mensagens autenticadas para evitar forjamento de identidade pelo cliente. Porém, endpoints administrativos legítimos (ex.: suspender um membro ou consultar tenant específico em painel admin) precisam referenciar um alvo.

## Alternativas
1. Permitir campos de escopo livremente sem marcação.
2. Usar nome explícito diferente (ex.: `target_user_id`) **ou** marcar com `(vexrs.policy.v1.field) = { target: true, reason: "..." }`, impondo I12 e listando exceções no relatório.

## Decisão
Adotar a alternativa **2** (spec §6.4, I7 + I12):
- Campos fora da lista proibida (`target_user_id`) passam sem exceção.
- Campos com nome proibido só são aceitos se marcados com `target: true` e `reason` não vazio, restritos a `min_role >= ADMIN_ROLE` (para `user_id`) ou superfície `ADMIN` (para `tenant_id`/`organization_id`/`org_id`).
- Todas as exceções `target` são contadas e listadas em `vexrs check --report`.

## Consequências
- Toda exceção fica explícita no diff do `.proto` e auditável em revisão de código.
- Coberto em `vexrs-policy::validate`, `vexrs-policy::report` e `vexrs-build`.
