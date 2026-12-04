//! Nomes de headers do protocolo de fio (spec §11.1).

/// Escopo pedido pelo cliente: `<org>/<tenant>` (tenant vazio = escopo de organização).
pub const CONTEXT: &str = "x-vexrs-context";
/// Chave de API (sempre escopo de tenant).
pub const API_KEY: &str = "x-api-key";
/// Token escopado a recurso (portal).
pub const PORTAL_TOKEN: &str = "x-vexrs-token";
/// Chave de idempotência (8 a 64 caracteres).
pub const IDEMPOTENCY_KEY: &str = "idempotency-key";
/// Resposta veio do cache de idempotência.
pub const IDEMPOTENT_REPLAY: &str = "x-vexrs-idempotent-replay";
/// Versão do protocolo (ADR-005).
pub const VERSION: &str = "x-vexrs-version";
/// Versão corrente do protocolo de fio suportada pelo servidor/cliente (ADR-005).
pub const PROTOCOL_VERSION: &str = "1";
/// Tempo de espera em segundos (em `ResourceExhausted` / `Aborted`).
pub const RETRY_AFTER: &str = "retry-after";
/// Metadata binária interna com o detalhe do erro. Removida antes da resposta.
pub const SOURCE_DETAILS_BIN: &str = "x-vexrs-source-details-bin";
