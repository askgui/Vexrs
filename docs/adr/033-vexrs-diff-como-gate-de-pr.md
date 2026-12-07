# ADR 033: vexrs diff como gate de PR (exit code, política perdida e saída Markdown)

- **Status:** proposta (evolui [ADR 032](032-diagnostico-causal-em-testes.md))
- **Data:** 2026-12-07

## Problema
O `vexrs diff` ([ADR 032](032-diagnostico-causal-em-testes.md), item 6) lista aberturas de acesso, mas sempre termina com código de saída `0`; um método que perde `MethodPolicy` aparece como `REMOVIDO` sem alerta (e um método novo sem `MethodPolicy` é ignorado); e a única saída estruturada é JSON, inadequada para comentar em PRs.

## Alternativas
1. Manter exit `0` e deixar o CI interpretar o JSON.
2. Exit code do próprio comando, com limiar configurável (`--fail-on`).
3. Falhar sempre que houver qualquer mudança de política.

## Decisão
Adotar a alternativa **2**:
- **Códigos de saída do `diff`:** `0` = sem aberturas (ou `--fail-on none`); `1` = ao menos uma abertura com `--fail-on opening`; `2` = erro de uso **ou** de carga de `--base`/`--target` (alinha com `vexrs check`, que usa `2` para falha de carga).
- **Limiar configurável:** `--fail-on <opening|none>`, padrão `opening`. O valor `none` preserva o comportamento antigo (sempre `0` em sucesso de execução). O valor `review` fica reservado e ainda não é aceito.
- **Política perdida e método sem política:** método que **existe** nos dois lados e perde `MethodPolicy` é classificado como `POLÍTICA REMOVIDA`, com abertura (`policy_removed` no JSON). Método **novo** sem `MethodPolicy` é `ADICIONADO SEM POLÍTICA`, com abertura (`added_without_policy` no JSON; a invariante I1 já o rejeitaria no build, e o `diff` passa a expô-lo sem depender do `check`). Método que ganha política passa a ser `POLÍTICA ADICIONADA`, sem abertura (`policy_added` no JSON). `REMOVIDO` passa a significar exclusivamente que o método deixou de existir.
- **Formato de saída:** `--format <text|markdown|json>` reutiliza `ReportFormat` de `vexrs-policy`; `--json` continua como sinônimo de `--format json` (rejeitando conflito com `--format` diferente de `json`).
- **Markdown para PR:** marcador oculto `<!-- vexrs-diff -->` na primeira linha (para atualizar comentário existente em PR), células escapadas, aberturas listadas primeiro e truncamento abaixo do limite de comentário do GitHub.

## Consequências
- **Quebra de comportamento (pré-`v1.0`):** pipelines de CI que executam `vexrs diff` esperando sempre `0` passam a falhar quando há abertura; a migração imediata é passar `--fail-on none`. Falha de carga de `--base`/`--target` muda de `1` para `2`.
- Não existe ainda mecanismo de aceite explícito (waiver) para aberturas intencionais; até lá, a saída é `--fail-on none` ou revisão humana.
- Os novos valores de `status` no JSON (`policy_removed`, `policy_added`, `added_without_policy`) são aditivos; consumidores que listam valores conhecidos de `status` devem tolerar novos rótulos.
- O que o `vexrs diff` ainda **não** enxerga neste escopo: políticas Cedar (`.cedar`), referências do git (`--base-ref`) e serviços sem `option (vexrs.policy.v1.service)`.
