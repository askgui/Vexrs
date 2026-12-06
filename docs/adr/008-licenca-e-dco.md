# ADR 008: Licença e modelo de contribuição (DCO)

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
Para publicar as crates Rust e os pacotes TypeScript sem atrito em projetos corporativos e open-source, o repositório precisa de uma licença explícita e de uma regra clara de certificação de autoria (DCO) para contribuições externas antes de aceitar pull requests.

## Alternativas
1. **Apenas `MIT`**, sem cláusula explícita de concessão de patentes.
2. **Dupla licença `MIT OR Apache-2.0` + DCO 1.1 (`Signed-off-by`)**, seguindo o padrão do ecossistema Rust/TypeScript.
3. **`MPL-2.0` ou `AGPL-3.0` + CLA**.

## Decisão
Adotar a alternativa **2**:
- Todos os pacotes do workspace (`crates/*`, `cli`, `packages/*`) passam a declarar licença SPDX **`MIT OR Apache-2.0`**.
- Contribuições externas utilizam **DCO 1.1** (*Developer Certificate of Origin*), exigindo `git commit -s` (`Signed-off-by`) em pull requests, documentado em [`CONTRIBUTING.md`](../../CONTRIBUTING.md).
- A publicação em registros públicos só ocorre a partir da preparação de lançamento da `v1.0`, salvo a reserva antecipada de nomes em `0.0.x` ([ADR-031](031-reserva-de-nomes-em-registros.md)); `examples/notes/server` permanece com `publish = false`.

## Consequências
- Adoção sem atrito tanto para quem prefere `MIT` quanto para empresas que exigem proteção de patentes da `Apache-2.0`.
- Pull requests são validados por checagem de `Signed-off-by` no CI.
- Os arquivos de texto integral [`LICENSE-MIT`](../../LICENSE-MIT) e [`LICENSE-APACHE`](../../LICENSE-APACHE) já estão presentes na raiz do repositório.
