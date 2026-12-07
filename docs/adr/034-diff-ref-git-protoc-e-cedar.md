# ADR 034: vexrs diff — ref do git, protoc no CI e diff semântico de políticas Cedar

- **Status:** proposta (evolui [ADR 033](033-vexrs-diff-como-gate-de-pr.md))
- **Data:** 2026-12-07

## Problema
O `vexrs diff` ([ADR 033](033-vexrs-diff-como-gate-de-pr.md)) compara apenas caminhos locais, depende do `protoc` externo sem fluxo de CI definido e ignora políticas Cedar (`.cedar`), onde a autorização muda de fato quando há motor ativo ([ADR 030](030-motor-cedar-plugavel.md)).

## Alternativas
- **Git:** (1) `git worktree`; (2) `git archive | tar`; (3) `git ls-tree` + `git cat-file` por arquivo.
- **`protoc`:** (1) embutir `protoc-bin-vendored`; (2) manter externo com `--protoc`, baseline `.bin` e CI com versão fixa.
- **Cedar:** (1) comparar texto ou hash dos arquivos; (2) comparar política a política por `@id`, com classificação monotônica conservadora.

## Decisão
- **Git:** adotar a alternativa **3** (`git ls-tree -r -z --full-tree` + `git cat-file blob`, sem shell, sem `tar` e sem alterar o repositório do usuário). A base padrão é o **merge-base** entre `--base-ref` e o head (`--head-ref` ou `HEAD`), salvo `--no-merge-base`.
- **`protoc`:** adotar a alternativa **2**, mantendo o [ADR 027](027-decoder-manual-e-protoc.md) intacto (`--protoc`, aviso quando `PROTOC` apontar para caminho inexistente, diretório temporário privado para compilação do descriptor e fluxo documentado com versão fixa no CI).
- **Cedar:** adotar a alternativa **2** (opt-in via `--engine cedar`, como no `vexrs check`). Cada política é comparada por `@id` em forma normalizada a partir do JSON EST (`Policy::to_json()`, insensível a formatação e comentários). A classificação é **conservadora**: só marca `ABERTURA` ou estreitamento quando a monotonicidade decorrer de regra estrutural; qualquer outro caso vira `REVISAR`.
- **Severidade `review`:** nova severidade intermediária entre `opening` e informativo. `--fail-on` passa a aceitar `review` (falha em abertura ou revisão), mantendo `opening` como padrão.
- **Carga recursiva de `.cedar`:** `PolicySource::dir` passa a percorrer subdiretórios em ordem determinística, ignorando symlinks (corrige o `vexrs check` também).

## Consequências
- `vexrs check --engine cedar` passa a ler arquivos `.cedar` em subpastas; repositórios que tinham arquivos esquecidos em subdiretórios passarão a avaliá-los.
- Limites conhecidos do diff Cedar: não prova equivalência semântica (sem solver SMT), por isso alterações não classificáveis por estrutura viram `REVISAR`; `Enforcement::Shadow` e outras configurações de runtime no builder não aparecem; hierarquias de grupos de ação são tratadas de forma conservadora (`REVISAR`).
- `--base-ref`/`--head-ref` exigem `git` no `PATH`, sem nenhuma operação de rede (compatível com o [ADR 023](023-diagnostico-offline-explain.md)).
- Sem `fetch-depth: 0` no CI, o cálculo de `merge-base` falha com mensagem orientando o checkout completo.
