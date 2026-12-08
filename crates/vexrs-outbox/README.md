# vexrs-outbox

> **Pre-release (`0.1.0`).** The API is unstable and may change without notice until `v1.0`. See the [repository](https://github.com/askgui/Vexrs).

Opt-in transactional outbox and signed `JobContext` propagation for [Vexrs](https://github.com/askgui/Vexrs).

- `OutboxStore` / `InMemoryOutboxStore` with atomic `commit_with` and credential payload rejection (`ensure_no_credentials`).
- `OutboxWorker` with retry/backoff and dead-letter handling.
- `JobContext` v2 signed with RustCrypto (`hmac`, `sha2`, `zeroize`), 128-bit `job_id` replay protection (`ReplayGuard`), key rotation (`JobKeyRing`), and actor revocation (`RevocationChecker`).
