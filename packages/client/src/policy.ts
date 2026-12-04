export interface MethodPolicyMeta {
  idempotent?: boolean;
  readOnly?: boolean;
}

export type MethodRef = {
  name?: string;
  service?: { typeName?: string };
  proto?: { options?: { idempotencyLevel?: number } };
};

export type MethodPolicyResolver = (method: MethodRef) => MethodPolicyMeta | undefined;

/**
 * Resolve metadados `idempotent` e `readOnly` do método (spec §9.5).
 * Usa primeiro o callback explícito (quando fornecido) e faz fallback para
 * `idempotency_level` padrão do Protobuf (`NO_SIDE_EFFECTS = 1`, `IDEMPOTENT = 2`).
 */
export function resolveMethodPolicy(
  method: MethodRef | undefined,
  resolver?: MethodPolicyResolver,
): MethodPolicyMeta {
  if (!method) return {};
  const explicit = resolver?.(method);
  if (explicit) return explicit;

  const level = method.proto?.options?.idempotencyLevel;
  if (level === 1) return { readOnly: true, idempotent: true };
  if (level === 2) return { idempotent: true };
  return {};
}
