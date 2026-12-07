# Usando `vexrs diff` como porteiro de Pull Request no CI

O comando `vexrs diff` compara a matriz de autorização entre a base da PR e a árvore atual (ou `--head-ref`) e bloqueia o merge quando detecta aberturas de acesso ou mudanças que exigem revisão.

## Códigos de saída

| Código | Significado |
|---|---|
| `0` | Nenhuma violação acima do limiar configurado em `--fail-on` |
| `1` | Abertura detectada (`--fail-on opening`, padrão) ou abertura/revisão (`--fail-on review`) |
| `2` | Erro de uso, ref ausente, histórico raso (`merge-base`), erro de `protoc` ou snapshot Cedar inválido |

Para apenas relatar sem reprovar a PR, passe `--fail-on none`.

## Fluxo recomendado (com `--base-ref` e `merge-base`)

No GitHub Actions, faça checkout com `fetch-depth: 0` para que o `git merge-base` encontre o ancestral comum entre a branch da PR e `origin/<base>` (evitando falsos positivos de restrições adicionadas na branch principal depois que a branch da PR foi aberta):

```yaml
name: policy-diff
on:
  pull_request:

env:
  PROTOC_VERSION: "36.2"

jobs:
  policy-diff:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: dtolnay/rust-toolchain@stable
      - uses: arduino/setup-protoc@v3
        with:
          version: ${{ env.PROTOC_VERSION }}
          repo-token: ${{ secrets.GITHUB_TOKEN }}
      - name: vexrs diff
        id: diff
        env:
          BASE_REF: ${{ github.base_ref }}
        run: |
          set +e
          vexrs diff \
            --base-ref "origin/$BASE_REF" \
            --proto-path proto \
            --policies-path policies \
            --engine cedar \
            --format markdown \
            --fail-on opening > diff.md
          echo "code=$?" >> "$GITHUB_OUTPUT"
          cat diff.md >> "$GITHUB_STEP_SUMMARY"
      - name: Comentário sticky
        if: github.event.pull_request.head.repo.full_name == github.repository
        uses: actions/github-script@v7
        with:
          script: |
            const fs = require('fs');
            const body = fs.readFileSync('diff.md', 'utf8');
            const marker = '<!-- vexrs-diff -->';
            const { owner, repo } = context.repo;
            const issue_number = context.issue.number;
            const comments = await github.paginate(github.rest.issues.listComments, { owner, repo, issue_number });
            const mine = comments.find(c => c.body && c.body.startsWith(marker));
            if (mine) await github.rest.issues.updateComment({ owner, repo, comment_id: mine.id, body });
            else await github.rest.issues.createComment({ owner, repo, issue_number, body });
      - name: Gate
        if: steps.diff.outputs.code != '0'
        run: exit ${{ steps.diff.outputs.code }}
```

Se o projeto não usar motor Cedar, omita `--engine cedar` e `--policies-path`.

> **Nota sobre o próprio repositório do Vexrs:** em uma branch recém-criada cuja base não contenha algum dos diretórios passados em `--proto-path`, o comando falha com código `2` (`a ref não contém ...`), garantindo falha fechada em vez de comparar contra uma base vazia.

## Fluxo alternativo sem histórico git na PR (baseline `.bin`)

Quando o CI da PR não puder fazer checkout completo do git, gere um descriptor binário na branch principal e compare a PR contra ele:

1. Na branch principal (`push` em `main`), gere e publique o artefato:
   ```bash
   vexrs gen --proto proto --descriptor-only --out policy-baseline.bin
   ```
2. Na PR, baixe `policy-baseline.bin` e compare contra o diretório `.proto` do alvo:
   ```bash
   vexrs diff --base policy-baseline.bin --target proto --format markdown --fail-on opening > diff.md
   ```

Neste fluxo, o `protoc` não é necessário para ler a base (`policy-baseline.bin`), mas **continua obrigatório para compilar o alvo (`proto/`)**.

## Instalação e versão fixa do `protoc`

O `vexrs` exige `protoc >= 3.15` externo ([ADR 027](adr/027-decoder-manual-e-protoc.md)).

- Fixe `version` e passe `repo-token: ${{ secrets.GITHUB_TOKEN }}` em `arduino/setup-protoc@v3` para evitar deriva de versão e limite de taxa da API do GitHub.
- Para apontar um binário específico localmente ou em runners customizados, passe `--protoc /caminho/para/protoc` ou defina a variável de ambiente `PROTOC`. Se `PROTOC` apontar para um caminho inexistente, o `vexrs diff` emite aviso e usa `protoc` do `PATH`; `--protoc` inexistente falha imediatamente com código `2`.

## Segurança e waivers no CI

- Use sempre o gatilho `pull_request`, **nunca** `pull_request_target`: o `protoc` lê arquivos `.proto` controlados pelo autor da PR.
- Passe `${{ github.base_ref }}` via variável de ambiente (`env: BASE_REF: ...`), nunca interpolado diretamente no shell.
- PRs vindas de forks recebem token somente leitura (`head.repo.full_name != github.repository`); por isso o passo do comentário sticky fica restrito ao mesmo repositório, enquanto o `$GITHUB_STEP_SUMMARY` continua funcionando normalmente.
- **Aceite formal (waivers):** para aberturas intencionais e aprovadas, declare uma entrada `[[waiver]]` em `.vexrs/waivers.toml` (detectado automaticamente, ou informe `--waivers <ARQ>`) com `method` (ou `policy_id`), `field`, `reason`, `owner` e `expires` (`YYYY-MM-DD`), protegendo `.vexrs/waivers.toml` via `CODEOWNERS`. Aberturas dispensadas viram `[DISPENSADO]` e não disparam falha no gate; waivers vencidos falham com código `2`. Use `--fail-on none` apenas para relatórios informativos sem bloqueio.
- Para relatórios em inglês no CI, passe `--lang en`.

## Limites conhecidos

- **Cedar:** a comparação é estrutural e conservadora (sem provador SMT). Mudanças que não podem ser classificadas por monotonicidade estrutural aparecem como `REVISAR`.
- **Configuração de runtime:** `Enforcement::Shadow` e opções configuradas apenas no builder do servidor não são visíveis ao `vexrs diff`.
- **Serviço sem `option` de serviço:** serviços sem `option (vexrs.policy.v1.service)` agora são sinalizados no resumo de serviços como `[ABERTURA]` (`ServiceDiff`), embora métodos declarados continuem herdando `Surface::Unspecified` até que o serviço declare política própria.
