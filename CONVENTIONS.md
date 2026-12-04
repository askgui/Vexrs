# Convenções do Vexrs

Regras normativas. Exceções só via ADR, com teste cobrindo o ponto excepcional e comentário
referenciando o ADR no código. Origem: spec §3 e Apêndice A.

## DEVE
- Declarar `surface` em todo serviço e `MethodPolicy` em todo método.
- Declarar `min_role` em todo método com `auth: REQUIRED`, leitura inclusive.
- Declarar `api_key` (`ALLOWED` ou `DENIED`) em todo método `REQUIRED`.
- Obter escopo e ator **apenas** do `AuthorizedState`.
- Usar IDs tipados entre camadas (`typed_id!`), nunca `String`/`Uuid` crus.
- Usar `#[code(...)]` e `#[public("...")]` em toda variante de erro (exceto `Internal`).
- Cobrir cada serviço novo com o teste de varredura e com teste de isolamento entre tenants.
- Passar `vexrs check`, `buf lint`, `buf breaking`, `cargo clippy`, `tsc --noEmit` no CI.

## NÃO DEVE
- Aceitar `tenant_id`, `organization_id` ou `user_id` do corpo para decidir autorização.
  (Alvo de operação legítimo: nome diferente, ex.: `target_user_id`, ou campo `target` com `reason`.)
- Colocar regra de negócio no handler.
- Acessar o banco a partir do handler.
- Fazer `fetch`/`axios` direto para dados de negócio no cliente: usar o transporte Vexrs.
- Enfraquecer o CI (`#[allow]` amplo, `ignoreBuildErrors`, testes ignorados).
- Expor detalhe interno de erro na mensagem pública.
- Copiar credenciais (tokens, API keys) para filas ou outbox.

## Checklist para uma feature nova
- [ ] `.proto` com pacote versionado e **sem** campos de escopo
- [ ] `ServicePolicy` e `MethodPolicy` sem `UNSPECIFIED`
- [ ] Domínio recebe o escopo como parâmetro
- [ ] Erros com `#[code]` e `#[public]`
- [ ] Handler fino
- [ ] Serviço registrado no builder
- [ ] Hooks TS usando `@vexrs/react`
- [ ] Testes: caminho feliz, sem credencial, papel insuficiente, isolamento entre tenants
- [ ] `vexrs check` verde
