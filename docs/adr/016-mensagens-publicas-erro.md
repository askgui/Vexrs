# ADR 016: Mensagens públicas obrigatórias em erros (`#[public]`)

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
Usar `Display` diretamente na mensagem gRPC devolvida ao cliente vaza SQL, caminhos de arquivo e stack traces quando um desenvolvedor esquece de sanitizar um erro de domínio.

## Alternativas
1. Enviar `Display` por padrão e pedir cuidado em code review.
2. Exigir `#[code(...)]` e `#[public("...")]` com literal estático (proibido em `#[code(Internal)]`) na macro `#[derive(VexrsError)]`.

## Decisão
Adotar a alternativa **2**: `vexrs-errors-derive` recusa compilar variantes sem `#[code(...)]`, variantes não-`Internal` sem `#[public("...")]` literal não vazio, ou `#[code(Internal)]` que tente declarar `#[public(...)]`. O `Display` original vai apenas para o log interno via `StripSourceDetailsLayer`, que remove `x-vexrs-source-details-bin` antes de enviar ao cliente.

## Consequências
- Vazamento acidental de detalhes internos via texto de erro vira erro de compilação.
- Validado por doctests `compile_fail` em `vexrs-errors` e fuzz de todos os códigos gRPC em `security_suite`.
