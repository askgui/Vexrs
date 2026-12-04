import { Code, ConnectError, type Interceptor } from "@connectrpc/connect";
import { VEXRS_HEADERS } from "./headers.js";
import { resolveMethodPolicy, type MethodPolicyResolver } from "./policy.js";

export interface RetryInterceptorOptions {
  /** Resolve metadados de política por método (spec §9.5). */
  getMethodPolicy?: MethodPolicyResolver;
  /** Número máximo de tentativas (incluindo a inicial). Padrão: 3. */
  maxAttempts?: number;
  /** Atraso base do backoff exponencial em ms. Padrão: 100. */
  baseDelayMs?: number;
  /** Função de espera injetável (para testes determinísticos). */
  sleep?: (ms: number) => Promise<void>;
}

const RETRYABLE_CODES = new Set<Code>([
  Code.Unavailable,
  Code.Aborted,
  Code.ResourceExhausted,
  Code.DeadlineExceeded,
]);

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function retryAfterMs(error: ConnectError): number | undefined {
  const raw = error.metadata.get(VEXRS_HEADERS.retryAfter);
  if (!raw) return undefined;
  const secs = Number(raw);
  return Number.isFinite(secs) && secs >= 0 ? secs * 1000 : undefined;
}

/**
 * Retentativa com backoff **apenas** para métodos `idempotent` ou `readOnly` (spec §9.2, §9.5).
 * Mutações não idempotentes nunca são repetidas automaticamente.
 */
export function retryInterceptor(options: RetryInterceptorOptions = {}): Interceptor {
  const maxAttempts = Math.max(1, options.maxAttempts ?? 3);
  const baseDelayMs = Math.max(0, options.baseDelayMs ?? 100);
  const sleep = options.sleep ?? defaultSleep;

  return (next) => async (req) => {
    const policy = resolveMethodPolicy(req.method, options.getMethodPolicy);
    const canRetry = !req.stream && Boolean(policy.idempotent || policy.readOnly);
    const attempts = canRetry ? maxAttempts : 1;

    let lastError: unknown;
    for (let attempt = 1; attempt <= attempts; attempt++) {
      try {
        return await next(req);
      } catch (e) {
        const err = ConnectError.from(e);
        lastError = err;
        if (attempt >= attempts || !RETRYABLE_CODES.has(err.code)) {
          throw err;
        }
        const delay = retryAfterMs(err) ?? baseDelayMs * 2 ** (attempt - 1);
        if (delay > 0) await sleep(delay);
      }
    }
    throw lastError;
  };
}
