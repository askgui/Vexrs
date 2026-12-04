import type { Interceptor } from "@connectrpc/connect";
import { formatContext, type VexrsContext } from "./format.js";
import { VEXRS_HEADERS, VEXRS_PROTOCOL_VERSION } from "./headers.js";

export interface ContextInterceptorOptions {
  /** Token Bearer da sessão. Injetado pelo app (o framework não conhece o seu auth). */
  getToken: () => string | undefined | Promise<string | undefined>;
  /**
   * Organização/tenant atuais. Função injetada, NÃO um roteador (spec §9.1):
   * o framework não conhece react-router, next/router etc.
   */
  getContext?: () => VexrsContext | undefined;
}

/** Anexa `Authorization` e `x-vexrs-context` a toda chamada. */
export function contextInterceptor(options: ContextInterceptorOptions): Interceptor {
  return (next) => async (req) => {
    const token = await options.getToken();
    if (token) req.header.set("Authorization", `Bearer ${token}`);

    const context = formatContext(options.getContext?.());
    if (context) req.header.set(VEXRS_HEADERS.context, context);

    if (!req.header.has(VEXRS_HEADERS.version)) {
      req.header.set(VEXRS_HEADERS.version, VEXRS_PROTOCOL_VERSION);
    }

    return await next(req);
  };
}
