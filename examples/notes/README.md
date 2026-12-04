# Exemplo: notes

Contrato de prova do Vexrs (`proto/app/api/notes/v1/notes.proto`). Servidor Rust e web React entram
nos Dias 5 e 6 de `docs/FIRST-TASKS.md`:

- `server/`: tonic + `Vexrs::builder()` + Postgres (a criar)
- `web/`: Vite + React usando `@vexrs/client` (a criar; `buf generate` escreve em `web/src/gen`)

Repare no contrato: nenhuma requisição carrega `tenant_id`/`user_id`, e toda política é explícita.
