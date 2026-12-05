# vexrs-outbox

Opt-in transactional outbox and experimental `JobContext` propagation for [Vexrs](https://github.com/askgui/Vexrs).

> **Security notice:** `JobContext` (`src/job.rs`) currently uses a pure-Rust SHA-256/HMAC implementation pending replacement with audited RustCrypto crates (`sha2`, `hmac`, `zeroize`). **Do not use `JobContext` in production until that migration is complete.**
