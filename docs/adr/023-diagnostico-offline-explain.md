# ADR 023: Diagnóstico de política offline (`vexrs explain`)

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
Desenvolvedores precisam simular por que uma chamada seria permitida ou negada sem subir servidor nem banco, mas expor um endpoint de diagnóstico em runtime revelaria a matriz de autorização para atacantes.

## Alternativas
1. Endpoint administrativo/debug no servidor RPC.
2. Diagnóstico estritamente **offline** disponível apenas na CLI (`vexrs explain`) e no harness de testes (`TestApp::explain`).

## Decisão
Adotar a alternativa **2** (spec §14.2): `vexrs_policy::explain` compartilha a mesma lógica de avaliação de política e inclui explicitamente a etapa `[SKIP] Autorização do recurso` para evidenciar o que cabe ao domínio. Nunca é exposto em `vexrs-server` como endpoint.

## Consequências
- Zero risco de exposição de regras internas em produção.
- Testado em `vexrs-policy::explain`, `cli` (`explain_cli_parses_spec_example`) e `crates/vexrs-testing/tests/security_suite.rs`.
