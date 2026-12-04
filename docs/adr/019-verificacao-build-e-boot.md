# ADR 019: Verificação estática no build e repetição no boot

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
Esperar o servidor subir em produção/staging para descobrir que faltou `MethodPolicy` ou há campo proibido no `.proto` atrasa o feedback. Por outro lado, confiar apenas no `build.rs` deixa passar descriptors carregados por outro caminho.

## Alternativas
1. Validar apenas no boot (`Vexrs::builder().build()`).
2. Validar estaticamente em `build.rs` / `vexrs check` (via `vexrs-build`) **e** repetir I1–I12 + checagens de configuração (I10, registro de serviços) no boot do servidor.

## Decisão
Adotar a alternativa **2** (spec §8.1): `vexrs_build::write_descriptor_and_check` interrompe a compilação em caso de violação, e `Vexrs::builder().build()` executa novamente todas as invariantes estáticas somadas às de runtime no boot.

## Consequências
- Violações de política quebram o build/CI antes mesmo do binário rodar.
- Validado em `examples/notes/server/build.rs` e `vexrs-build`.
