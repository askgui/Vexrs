# Exemplo: notes

Contrato de prova do Vexrs (`proto/app/api/notes/v1/notes.proto`).

- `server/` (`notes-server`): servidor Tonic + gRPC-Web (`tonic-web`) + `vexrs-build` no `build.rs` + `VexrsGateLayer` + `StripSourceDetailsLayer` + `RequestExt` (`TenantScope` via `vexrs-store`) + `#[derive(VexrsError)]` + outbox transacional (`vexrs-outbox` em `CreateNote`).
  ```bash
  cargo run -p notes-server       # sobe em 127.0.0.1:8080 (ou VEXRS_ADDR)
  cargo test -p notes-server      # testes ponta a ponta + sweep_policy no serviço tonic real
  ```
- `web/` (`notes-web`): cliente browser Vite + React consumindo `@vexrs/client` e `@vexrs/react` sobre gRPC-Web, com tipos TS gerados via `buf generate` e teste e2e em navegador real via Playwright:
  ```bash
  pnpm --dir examples/notes/web gen
  pnpm --dir examples/notes/web build
  cargo build -p notes-server --locked
  node examples/notes/web/e2e/browser.mjs
  ```

Repare no contrato: nenhuma requisição carrega `tenant_id`/`user_id`, e toda política é explícita.
