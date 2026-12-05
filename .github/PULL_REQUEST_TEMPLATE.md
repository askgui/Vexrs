## Resumo

<!-- Descreva o que muda e por quê. -->

## Checklist de PR (`docs/HARDENING.md` §9.1)

- [ ] Teste escrito **antes** e visto falhando quando se trata de correção de segurança.
- [ ] `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`.
- [ ] `pnpm -r typecheck && pnpm -r test && pnpm -r build` (quando tocar em TypeScript).
- [ ] `vexrs check --report` verde no repositório.
- [ ] ADR criado ou atualizado em `docs/adr/` quando houve decisão.
- [ ] `README.md`, `CLAUDE.md` e a tabela de progresso de `docs/HARDENING.md` atualizados.
- [ ] Todos os commits com `Signed-off-by` (`git commit -s`, DCO 1.1).
- [ ] Nenhum segredo, nenhum `unwrap()` novo em caminho de requisição, nenhum `#[allow]` amplo.
