# Quickstart (em menos de 15 minutos)

**Verified EXposure Rules for Services** *(regras de exposição verificadas para serviços)*.

Guia rápido para instalar pré-requisitos, validar um contrato `.proto`, subir o servidor de exemplo e fazer a primeira chamada autenticada.

---

## 1. Pré-requisitos por sistema operacional

Você precisa de **Rust (stable)**, **Node.js 20+ com `pnpm`**, e **`protoc >= 3.15`** no `PATH` (ou via variável `PROTOC`):

- **Linux (Debian/Ubuntu):**
  ```bash
  sudo apt-get update && sudo apt-get install -y protobuf-compiler
  protoc --version   # confira >= 3.15 (ex.: libprotoc 21+ ou 3.21+)
  ```
- **macOS (Homebrew):**
  ```bash
  brew install protobuf
  protoc --version
  ```
- **Windows (winget):**
  ```powershell
  winget install Google.Protobuf
  protoc --version
  ```
  Se o `protoc` estiver em outra pasta, defina `$env:PROTOC = "C:\caminho\para\protoc.exe"`.

Confira o ambiente com o diagnóstico embutido (ou instale globalmente com `cargo install vexrs-cli`):

```bash
cargo run -q -p vexrs-cli -- doctor
```

---

## 2. Validar um contrato e gerar um serviço novo

Para testar no repositório atual:

```bash
cargo run -q -p vexrs-cli -- check --report
```

Para criar um esqueleto de aplicação nova:

```bash
cargo run -q -p vexrs-cli -- new app minha-api
```

Edite o `.proto` gerado substituindo os `TODO` de `option (vexrs.policy.v1.service)` e `option (vexrs.policy.v1.method)` (nenhum campo pode ficar `UNSPECIFIED`, e requisições autenticadas não podem conter `tenant_id` ou `user_id` sem exceção `target`). Rode novamente:

```bash
cargo run -q -p vexrs-cli -- check --proto minha-api/proto --report
```

---

## 3. Subir o servidor de exemplo (`notes-server`)

```bash
cargo run -p notes-server
```

Por padrão ele sobe em `127.0.0.1:8080` (configure com `VEXRS_ADDR`) aceitando gRPC (HTTP/2) e gRPC-Web (HTTP/1.1), com CORS liberando `http://localhost:5173` no binário de exemplo (ou configure `VEXRS_ALLOWED_ORIGINS`).

---

## 4. Chamar e verificar o isolamento

Os testes de integração reais por TCP em `examples/notes/server/tests/notes_e2e.rs` validam todo o fluxo (HTTP/2, HTTP/1.1 gRPC-Web, pré-voo CORS, idempotência e cenários negativos):

```bash
cargo test -p notes-server
```

Com o `notes-server` rodando (autenticador demo `Bearer demo:<usuario>:<papel>`), uma chamada sem `Authorization` retorna `UNAUTHENTICATED`, uma chamada como `member` em `DeleteNote` retorna `PERMISSION_DENIED`, e uma nota criada em `acme/prod` não aparece em `globex/prod` (devolvendo `NOT_FOUND`).

---

## Próximas leituras

- Regras normativas: [`CONVENTIONS.md`](../CONVENTIONS.md)
- Gate de PR e políticas no CI (`vexrs diff`): [`docs/ci-diff.md`](ci-diff.md)
- Teste de carga orientado à política (`vexrs loadtest`): [`docs/load-testing.md`](load-testing.md)
- Arquitetura completa: [`docs/architecture/README.md`](architecture/README.md)
- Plano pré-`v1.0`: [`docs/roadmap.md`](roadmap.md)
