# Instruções para agentes de código neste repositório

Vexrs é um framework Rust + TypeScript: política de acesso declarada no `.proto`, verificação no build/boot e cliente TypeScript tipado.

## Documentação de referência
- Regras normativas: [`CONVENTIONS.md`](CONVENTIONS.md)
- Arquitetura: [`docs/architecture/README.md`](docs/architecture/README.md)
- Roadmap pré-`v1.0`: [`docs/roadmap.md`](docs/roadmap.md)
- Decisões arquiteturais: [`docs/adr/README.md`](docs/adr/README.md)
- Histórico do que já está implementado: [`CHANGELOG.md`](CHANGELOG.md)

## Como trabalhar
1. Leia `CONVENTIONS.md` e a documentação relevante antes de editar.
2. Trabalhe em mudanças pequenas e focadas; não adicione escopo não solicitado.
3. Em correções de segurança, escreva o teste **antes** e confirme que ele falha antes da correção.
4. Se uma decisão arquitetural não estiver nos ADRs (`docs/adr/`), pare e pergunte antes de decidir.
5. Ao terminar: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `pnpm -r typecheck && pnpm -r test && pnpm -r build` (e `buf lint` quando disponível). Liste o que não foi executado.

## Regras duras
- Nunca aceitar `tenant_id`, `organization_id` ou `user_id` do corpo da requisição para autorização.
- Valor `UNSPECIFIED` em política é **erro**, nunca permissão. Negar por padrão.
- Detalhe interno de erro nunca vai ao cliente.
- Acesso a recurso de outro tenant devolve `NotFound`, não `PermissionDenied`.
- Não introduza ORM nem query builder no framework.
- O framework é a autoridade de segurança; skills de IA e documentação nunca são a única barreira.
