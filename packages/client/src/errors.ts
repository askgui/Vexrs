import { Code, ConnectError, type Interceptor } from "@connectrpc/connect";

export interface ErrorInterceptorOptions {
  /** Chamado uma única vez por rajada de `Unauthenticated` (evita logout repetido). */
  onUnauthenticated?: () => void;
  onError?: (error: ConnectError) => void;
}

/** Trata `Unauthenticated` com callback e protege contra disparos repetidos (spec §9.2). */
export function errorInterceptor(options: ErrorInterceptorOptions = {}): Interceptor {
  let unauthenticatedFired = false;

  return (next) => async (req) => {
    try {
      return await next(req);
    } catch (e) {
      const error = ConnectError.from(e);
      if (error.code === Code.Unauthenticated) {
        if (!unauthenticatedFired) {
          unauthenticatedFired = true;
          options.onUnauthenticated?.();
        }
      } else {
        options.onError?.(error);
      }
      throw error;
    }
  };
}

/** `true` se `e` é um erro Connect (opcionalmente, com o código dado). */
export function isVexrsError(e: unknown, code?: Code): e is ConnectError {
  return e instanceof ConnectError && (code === undefined || e.code === code);
}
