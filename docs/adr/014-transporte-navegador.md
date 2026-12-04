# ADR 014: Transporte no navegador (`gRPC-Web`)

- **Status:** aceita (validada em `examples/notes/server`)
- **Data:** 2026-12-04

## Problema
Navegadores não falam HTTP/2 gRPC bruto de forma universal. O cliente TypeScript (`@vexrs/client`) e o servidor Tonic precisam compartilhar um transporte compatível com gRPC, headers customizados e `@connectrpc/connect-query`.

## Alternativas
1. **`gRPC-Web` (`tonic-web` no servidor + `createGrpcWebTransport` no cliente)**.
2. Implementar suporte ao protocolo Connect (JSON/HTTP) nativamente no servidor Rust.

## Decisão
Adotar **`gRPC-Web` na v0.x**:
- Servidor: `tonic-web` (`GrpcWebLayer::new()`) com `.accept_http1(true)` e `CorsLayer` expondo `grpc-status`, `grpc-message`, `grpc-status-details-bin`, `x-vexrs-idempotent-replay`, `retry-after` e `x-vexrs-version`.
- Cliente: `@connectrpc/connect-web` (`createGrpcWebTransport`).

## Consequências
- Validado por teste de integração HTTP/1.1 `application/grpc-web` com CORS em `examples/notes/server/tests/notes_e2e.rs`.
- Falta validar manualmente em navegador real quando `examples/notes/web` estiver gerado via `buf generate`.
