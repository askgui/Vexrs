# Guia de Publicação (`releasing`)

Este documento descreve o procedimento manual para publicar artefatos (`0.2.0` e futuros releases) do Vexrs no **crates.io**, **npm** e **Buf Schema Registry (BSR)**.

> **Nota de segurança:** nunca grave, imprima ou commite tokens (`CARGO_REGISTRY_TOKEN`, `NPM_TOKEN`, `BUF_TOKEN`). Forneça-os apenas via variáveis de ambiente ou sessões locais autenticadas na hora de publicar.

## 1. Pré-voo (obrigatório antes de publicar)

Execute toda a suíte de verificação local:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run -q -p vexrs-cli --locked -- check --report
pnpm install --frozen-lockfile && pnpm -r typecheck && pnpm -r test && pnpm -r build
buf lint && buf build
bash scripts/check-tagline.sh
```

Valide também os pacotes em modo simulado (`--dry-run`) antes de enviar qualquer coisa:

```bash
bash scripts/publish-crates.sh
bash scripts/publish-npm.sh
```

Confirme ainda que:
- Os arquivos de licença (`LICENSE-MIT`, `LICENSE-APACHE`) e `README.md` constam em `cargo package --list -p <crate> --locked`.
- Os tarballs npm (`pnpm --dir packages/client pack` e `pnpm --dir packages/react pack`) resolvem `"@vexrs/client": "workspace:*"` para a versão real e contêm `dist/` e `README.md`.
- Se o objetivo for um release versionado (ex.: `0.1.0-rc.1` ou `v1.0.0`), os testes passaram no commit exato que receberá a tag (`git tag -s vX.Y.Z`).

## 2. Publicar crates no crates.io

As crates devem ser publicadas na ordem de dependência. O script [`scripts/publish-crates.sh`](../scripts/publish-crates.sh) executa em `--dry-run` por padrão; para publicar de verdade, defina `CARGO_REGISTRY_TOKEN` e passe `--execute`:

```bash
export CARGO_REGISTRY_TOKEN="cio_..."
bash scripts/publish-crates.sh --execute
```

No Windows PowerShell (simula com `-DryRun`, ou publica de verdade com `-Execute` solicitando o token de forma oculta caso `CARGO_REGISTRY_TOKEN` não esteja definido):

```powershell
.\scripts\publish-crates.ps1 -DryRun
.\scripts\publish-crates.ps1 -Execute
```

Ordem aplicada pelo script:
1. `vexrs-core`
2. `vexrs-policy`
3. `vexrs-errors-derive`
4. `vexrs-errors`
5. `vexrs-build`
6. `vexrs-store`
7. `vexrs-outbox`
8. `vexrs-server`
9. `vexrs-testing`
10. `vexrs-store-postgres`
11. `vexrs-store-redis`
12. `vexrs-cedar`
13. `vexrs-loadtest`
14. `vexrs-cli`
15. `vexrs`

Em caso de limite de taxa (HTTP 429), o script aguarda e tenta novamente automaticamente. Se interromper em algum crate, retome do ponto exato com:

```bash
bash scripts/publish-crates.sh --execute --from <nome-do-crate>
```

> **Dicas:** o crates.io costuma limitar a criação de crates novas em sequência (HTTP 429). O script espera e tenta de novo, mas pode ser preciso retomar com `--from`. No Windows, rode os scripts pelo Git Bash ou WSL (são `bash` e usam `python`).

> **Atenção:** nomes no crates.io não podem ser removidos depois de publicados (apenas marcados como *yank* via `cargo yank`). A crate `examples/notes/server` (`notes-server`) permanece com `publish = false`.

## 3. Publicar pacotes no npm

O script [`scripts/publish-npm.sh`](../scripts/publish-npm.sh) publica com `--access public` na ordem `@vexrs/client` → `@vexrs/react` (e `vexrs`, caso exista `packages/vexrs/package.json`):

```bash
export NPM_TOKEN="npm_..."
bash scripts/publish-npm.sh --execute
```

No Windows PowerShell (publica por padrão e solicita colar o token de forma oculta; use `-DryRun` para simular):

```powershell
.\scripts\publish-npm.ps1
```

Alternativamente, faça login interativo antes com `npm login` e execute `bash scripts/publish-npm.sh --execute` (via Git Bash/WSL) ou `.\scripts\publish-npm.ps1`. Para retomar a partir de um pacote específico, use `--from @vexrs/react` (ou `-From @vexrs/react`).

## 4. Publicar módulo `.proto` no Buf Schema Registry (BSR)

O arquivo [`buf.yaml`](../buf.yaml) nomeia apenas o módulo principal (`buf.build/vexrs/vexrs` em `proto/`), deixando `examples/notes/proto` sem nome. Para enviar somente o módulo nomeado, use `--exclude-unnamed`:

```bash
buf registry login   # ou export BUF_TOKEN="..."
buf lint && buf build
buf push --exclude-unnamed
```

Se o repositório `buf.build/vexrs/vexrs` ainda não existir no BSR, crie-o na primeira publicação (ou adicione `--create --create-visibility public` ao comando `buf push`).

> **Lembrete ([ADR-009](adr/009-numeros-extensao-protobuf.md)):** os números de extensão `50100..=50102` em `proto/vexrs/policy/v1/policy.proto` continuam provisórios até o registro global no repositório oficial do Protobuf para a `v1.0`.
