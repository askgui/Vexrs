import type { Interceptor } from "@connectrpc/connect";
import { VEXRS_HEADERS } from "./headers.js";
import { resolveMethodPolicy, type MethodPolicyResolver } from "./policy.js";

export interface IdempotencyInterceptorOptions {
  /** Resolve metadados de política por método (spec §9.5). */
  getMethodPolicy?: MethodPolicyResolver;
  /** Gerador customizado de chave (8 a 64 caracteres). Padrão: `crypto.randomUUID()`. */
  generateKey?: () => string;
}

function defaultKey(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 14)}`;
}

/**
 * Anexa `idempotency-key` em métodos `idempotent` (quando ainda ausente) e a
 * preserva entre retentativas sobre a mesma requisição (spec §9.2).
 */
export function idempotencyInterceptor(
  options: IdempotencyInterceptorOptions = {},
): Interceptor {
  const generate = options.generateKey ?? defaultKey;

  return (next) => async (req) => {
    const policy = resolveMethodPolicy(req.method, options.getMethodPolicy);
    if (policy.idempotent && !req.header.has(VEXRS_HEADERS.idempotencyKey)) {
      req.header.set(VEXRS_HEADERS.idempotencyKey, generate());
    }
    return await next(req);
  };
}
