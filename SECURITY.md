# Security Policy

## Current Status

This repository is in **pre-release (`v0.x`, `publish = false`)**.

- **Do not use `JobContext` (`crates/vexrs-outbox/src/job.rs`) in production** until the custom SHA-256/HMAC primitives are replaced with audited RustCrypto crates (`sha2`, `hmac`, `zeroize`).
- **Do not use `examples/notes/server` in production:** its demo authenticators (`DemoBearerAuth`, `DemoApiKeyAuth`) accept static demonstration tokens.

## Reporting a Vulnerability

**Do not open a public GitHub issue** for security vulnerabilities.

Please submit a private report through one of the following channels:

1. **GitHub Security Advisories (preferred):** `Security` -> `Report a vulnerability` on this repository (`https://github.com/askgui/Vexrs/security/advisories/new`).
2. **Email:** <askgui.org@gmail.com> (with subject `[Vexrs Security] ...`).

Include in your report:

1. Description of the flaw and impact (privilege escalation, cross-tenant leak, policy bypass, secret exposure).
2. Minimal reproduction steps or failing test case.
3. Affected crate(s), version, or commit SHA.

### Response Timeline

- **Initial acknowledgment:** within **72 hours**
- **Triage and severity assessment:** within **7 days**
- **Coordinated disclosure:** we will work with you on a fix and advisory timeline before public disclosure.

## Verifiable Design Principles

- Fail-closed by default: `UNSPECIFIED` policy values, unresolved request types, and methods without policy fail at build/boot or return `PermissionDenied`.
- Cross-tenant resource access returns `NotFound`, never `PermissionDenied`.
- Internal error details (`x-vexrs-source-details-bin`) and secrets (`SecretString`, `SecretBytes`) are never exposed to clients or logs.
