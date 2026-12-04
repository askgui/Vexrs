# Instruções para o Claude Code neste repositório

Vexrs é um framework Rust + TypeScript: política de acesso declarada no `.proto`, verificação no
build/boot, cliente TypeScript tipado. **A especificação é `docs/SPEC.md`.** As regras são `CONVENTIONS.md`.

## Como trabalhar
1. Leia `CONVENTIONS.md`, `docs/FIRST-TASKS.md` e a seção relevante de `docs/SPEC.md` antes de codar.
2. Trabalhe **uma tarefa por vez** (um dia de `docs/FIRST-TASKS.md`). Não adicione nada fora do escopo.
3. Escreva o teste **antes**: o comportamento esperado está na spec (ex.: §8, §13).
4. Se uma decisão não estiver nos ADRs (`docs/adr/`), pare e pergunte antes de decidir.
5. Ao terminar: `cargo fmt --all`, `cargo clippy --workspace --all-targets`, `cargo test --workspace`,
   `pnpm -r typecheck`, `pnpm -r test`, `buf lint`. Liste o que **não** foi feito.

## Regras duras
- Nunca aceitar `tenant_id`/`organization_id`/`user_id` do corpo da requisição para autorização.
- Valor `UNSPECIFIED` em política é **erro**, nunca permissão. Negar por padrão.
- Detalhe interno de erro nunca vai ao cliente.
- Acesso a recurso de outro tenant devolve `NotFound`, não `PermissionDenied` (spec §11.3).
- Não introduza ORM nem query builder no framework (spec §1.3).
- O framework é a autoridade de segurança; skills de IA e documentação nunca são a única barreira.

## Estado atual (leia antes de assumir que algo existe)
- Existem e têm testes: `vexrs-core`, `vexrs-policy` (invariantes e relatório), `vexrs-errors`,
  `vexrs-server` (builder e verificação no boot, sem tonic), `vexrs-cli` (`check`/`report` com `--demo`).
- **Não existem ainda:** leitura real de `.proto` (`vexrs-build`), camada tonic/tower, `RequestExt`,
  derive de erro, harness `TestApp`, eventos de decisão, idempotência, rate limit, exemplo ponta a ponta.
- O prototipo da §8 (`crates/vexrs-build`) é a prioridade nº 1 e valida ou derruba a tese central.
