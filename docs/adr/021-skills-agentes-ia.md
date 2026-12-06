# ADR 021: Skills para agentes de IA

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
Times usando agentes de IA precisam que código gerado para novos serviços, revisões de segurança e testes siga as convenções do Vexrs sem copiar ou divergir das regras normativas de `CONVENTIONS.md`.

## Alternativas
1. **Deixar fora do repositório**, dependendo de prompts ad-hoc em cada projeto.
2. **Pacote opcional oficial em `skills/` na raiz do repositório**, organizado por fluxo de trabalho (`vexrs-add-service`, `vexrs-security-review`, `vexrs-write-security-tests`).

## Decisão
Adotar a alternativa **2**:
- Hospedar as skills em [`skills/`](../../skills/README.md) na raiz do repositório.
- **Fonte única da verdade:** as skills não copiam listas normativas de `CONVENTIONS.md` ou da documentação em `docs/`; apenas referenciam os arquivos originais e exigem a execução de `vexrs check`, `vexrs check --report` e `cargo test` como árbitro final.
- **Autoridade:** skills são orientação opcional e nunca substituem as barreiras de compilação, boot (`Vexrs::builder().build()`) ou CI (`vexrs check`, `TestApp::sweep_policy`).

## Consequências
- Regras continuam centralizadas em [`CONVENTIONS.md`](../../CONVENTIONS.md) e na implementação Rust, evitando divergência quando invariantes evoluem.
- Projetos consumidores podem instalar ou referenciar `skills/` diretamente.
