# ADR 027: Papel do decoder manual de descriptor e requisito de protoc

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
O `vexrs-build` decodifica `FileDescriptorSet` manualmente via `prost::encoding` (ADR-011) e chama o binário `protoc` externo (H2.4 / H2.5). Era necessário definir:
1. O papel do decoder manual frente a uma eventual adoção de `prost-reflect` / `protox`.
2. Se o `protoc` continua sendo exigido instalado no sistema ou embutido via `protoc-bin-vendored`.

## Alternativas
1. Manter o decoder manual como padrão (zero dependências extras no caminho de build) e usar `prost-reflect` como oráculo diferencial de testes quando houver acesso a `crates.io`; exigir `protoc >= 3.15` instalado no sistema.
2. Substituir o decoder manual por `prost-reflect` + `protox` em produção, removendo `protoc`.
3. Manter o decoder manual e embutir `protoc-bin-vendored` como fallback automático.

## Decisão
Escolhida a **alternativa 1**:
- O decoder manual via `prost::encoding` permanece como **implementação padrão** do `vexrs-build`, protegido pela suíte de matriz (H2.2), testes de entradas hostis (H2.3) e limites de tamanho/profundidade.
- `prost-reflect` será adicionado apenas como dependência de teste/oráculo diferencial (H2.5) assim que o ambiente tiver acesso ao `crates.io`, garantindo equivalência semântica em todas as fixtures.
- O `protoc` instalado no ambiente (`>= 3.15`, para suportar `proto3 optional` sem flag experimental) continua sendo obrigatório e verificado em tempo de build via `check_protoc_version`, sem embutir binários via `protoc-bin-vendored`.

## Consequências
- O build principal do framework não herda peso extra de crates nem binários pré-compilados de terceiros.
- Os pré-requisitos de `protoc >= 3.15` por sistema operacional (Linux, macOS, Windows) e o uso da variável `PROTOC` ficam documentados no `README.md` / `README.en.md`.
- Se o teste diferencial futuro com `prost-reflect` revelar divergência em alguma fixture, a correção deve ocorrer antes do corte `v1.0`.
