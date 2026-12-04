import type { Interceptor } from "@connectrpc/connect";
import { redact } from "./redact.js";

/** Log de desenvolvimento com campos sensíveis mascarados. Não use em produção. */
export function redactingLogger(options: { fields: readonly string[]; enabled?: boolean }): Interceptor {
  return (next) => async (req) => {
    if (options.enabled === false) return await next(req);
    console.debug(`[vexrs] → ${req.method.name}`, redact(req.message, options.fields));
    const res = await next(req);
    return res;
  };
}
