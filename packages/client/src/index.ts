export { VEXRS_HEADERS } from "./headers.js";
export { formatContext, type VexrsContext } from "./format.js";
export { redact } from "./redact.js";
export { contextInterceptor, type ContextInterceptorOptions } from "./context.js";
export { errorInterceptor, isVexrsError, type ErrorInterceptorOptions } from "./errors.js";
export { redactingLogger } from "./logging.js";
export { createVexrsTransport, type VexrsTransportOptions } from "./transport.js";

// TODO (v0.4, spec §9.2): idempotencyInterceptor e retryInterceptor,
// que leem `idempotent`/`readOnly` dos metadados de política gerados.
