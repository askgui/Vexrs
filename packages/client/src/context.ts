import type { Interceptor } from "@connectrpc/connect";
import { formatContext, type VexrsContext } from "./format.js";
import { VEXRS_HEADERS, VEXRS_PROTOCOL_VERSION } from "./headers.js";

export interface ContextInterceptorOptions {
  /** Token Bearer da sessão. Injetado pelo app (o framework não conhece o seu auth). */
  getToken?: () => string | undefined | Promise<string | undefined>;
  /** Chave de API (`x-api-key`) para uso machine-to-machine na superfície `API`. */
  getApiKey?: () => string | undefined | Promise<string | undefined>;
  /** Token escopado a recurso (`x-vexrs-token`) para superfície `PORTAL`. */
  getPortalToken?: () => string | undefined | Promise<string | undefined>;
  /** Hook opcional para renovação de token Bearer quando ausente/expirado (ADR-010). */
  refreshToken?: () => Promise<string | undefined>;
  /**
   * Organização/tenant atuais. Função injetada, NÃO um roteador (spec §9.1):
   * o framework não conhece react-router, next/router etc.
   */
  getContext?: () => VexrsContext | undefined;
}

/**
 * Anexa **no máximo uma** credencial (`Authorization` | `x-api-key` | `x-vexrs-token`),
 * `x-vexrs-context` e `x-vexrs-version` a toda chamada (spec §9.2, §11.1, §11.2).
 */
export function contextInterceptor(options: ContextInterceptorOptions): Interceptor {
  return (next) => async (req) => {
    let bearer = await options.getToken?.();
    if (!bearer && options.refreshToken) {
      bearer = await options.refreshToken();
    }
    const apiKey = await options.getApiKey?.();
    const portalToken = await options.getPortalToken?.();

    const presentCount = [bearer, apiKey, portalToken].filter(
      (v) => v !== undefined && v.length > 0,
    ).length;
    if (presentCount > 1) {
      throw new Error("vexrs: envie apenas uma credencial por requisição (§11.2)");
    }

    if (apiKey) {
      req.header.set(VEXRS_HEADERS.apiKey, apiKey);
    } else if (portalToken) {
      req.header.set(VEXRS_HEADERS.portalToken, portalToken);
    } else if (bearer) {
      req.header.set("Authorization", `Bearer ${bearer}`);
    }

    const context = formatContext(options.getContext?.());
    if (context) req.header.set(VEXRS_HEADERS.context, context);

    if (!req.header.has(VEXRS_HEADERS.version)) {
      req.header.set(VEXRS_HEADERS.version, VEXRS_PROTOCOL_VERSION);
    }

    return await next(req);
  };
}
