/** Nomes de headers do protocolo de fio (spec §11.1). Espelha `vexrs_core::headers`. */
export const VEXRS_PROTOCOL_VERSION = "1" as const;

export const VEXRS_HEADERS = {
  context: "x-vexrs-context",
  apiKey: "x-api-key",
  portalToken: "x-vexrs-token",
  idempotencyKey: "idempotency-key",
  idempotentReplay: "x-vexrs-idempotent-replay",
  version: "x-vexrs-version",
  retryAfter: "retry-after",
} as const;
