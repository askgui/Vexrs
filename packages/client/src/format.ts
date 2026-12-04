/** Contexto pedido pelo cliente. O servidor sempre valida contra a credencial (spec §2.6). */
export interface VexrsContext {
  org?: string;
  tenant?: string;
}

/**
 * Valor do header `x-vexrs-context`: `<org>/<tenant>`.
 * Tenant vazio significa escopo de organização. Sem `org`, não há header.
 */
export function formatContext(ctx: VexrsContext | undefined): string | undefined {
  if (!ctx || !ctx.org) return undefined;
  return `${ctx.org}/${ctx.tenant ?? ""}`;
}
