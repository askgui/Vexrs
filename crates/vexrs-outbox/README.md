# vexrs-outbox

> **Pré-lançamento (`0.0.x`).** Esta versão reserva o nome do crate. A API é instável e
> pode mudar sem aviso até a `v1.0`. Veja o [repositório](https://github.com/askgui/Vexrs).

Opt-in transactional outbox and signed `JobContext` propagation for [Vexrs](https://github.com/askgui/Vexrs).

- `OutboxStore` / `InMemoryOutboxStore` with atomic `commit_with` and credential payload rejection (`ensure_no_credentials`).
- `OutboxWorker` with retry/backoff and dead-letter handling.
- `JobContext` v2 signed with RustCrypto (`hmac`, `sha2`, `zeroize`), 128-bit `job_id` replay protection (`ReplayGuard`), key rotation (`JobKeyRing`), and actor revocation (`RevocationChecker`).
