import { Code, ConnectError } from "@connectrpc/connect";
import { describe, expect, it, vi } from "vitest";
import { contextInterceptor } from "./context.js";
import { errorInterceptor, isVexrsError } from "./errors.js";
import { VEXRS_HEADERS } from "./headers.js";
import { idempotencyInterceptor } from "./idempotency.js";
import { redactingLogger } from "./logging.js";
import { retryInterceptor } from "./retry.js";

function fakeReq(methodName = "ListNotes", idempotencyLevel?: number) {
  return {
    stream: false as const,
    url: `http://localhost/app.api.notes.v1.NotesService/${methodName}`,
    init: {},
    header: new Headers(),
    contextValues: {} as never,
    service: { typeName: "app.api.notes.v1.NotesService" } as never,
    method: {
      name: methodName,
      service: { typeName: "app.api.notes.v1.NotesService" },
      proto: idempotencyLevel !== undefined ? { options: { idempotencyLevel } } : undefined,
    } as never,
    message: {} as never,
  };
}

describe("contextInterceptor", () => {
  it("attaches Authorization and x-vexrs-context when provided", async () => {
    const interceptor = contextInterceptor({
      getToken: async () => "jwt_123",
      getContext: () => ({ org: "acme", tenant: "prod" }),
    });

    const next = vi.fn(async (req) => req as never);
    const handler = interceptor(next);
    const req = fakeReq();

    await handler(req as never);

    expect(req.header.get("Authorization")).toBe("Bearer jwt_123");
    expect(req.header.get(VEXRS_HEADERS.context)).toBe("acme/prod");
    expect(req.header.get(VEXRS_HEADERS.version)).toBe("1");
    expect(next).toHaveBeenCalledOnce();
  });

  it("omits headers when token and context are absent", async () => {
    const interceptor = contextInterceptor({
      getToken: () => undefined,
      getContext: () => undefined,
    });

    const next = vi.fn(async (req) => req as never);
    const handler = interceptor(next);
    const req = fakeReq();

    await handler(req as never);

    expect(req.header.has("Authorization")).toBe(false);
    expect(req.header.has(VEXRS_HEADERS.context)).toBe(false);
  });

  it("supports x-api-key, x-vexrs-token, refreshToken fallback and rejects conflicting credentials", async () => {
    const next = vi.fn(async (req) => req as never);

    const apiKeyReq = fakeReq();
    await contextInterceptor({ getApiKey: () => "key_live_1" })(next)(apiKeyReq as never);
    expect(apiKeyReq.header.get(VEXRS_HEADERS.apiKey)).toBe("key_live_1");
    expect(apiKeyReq.header.has("Authorization")).toBe(false);

    const portalReq = fakeReq();
    await contextInterceptor({ getPortalToken: () => "pt_abc" })(next)(portalReq as never);
    expect(portalReq.header.get(VEXRS_HEADERS.portalToken)).toBe("pt_abc");

    const refreshReq = fakeReq();
    await contextInterceptor({
      getToken: () => undefined,
      refreshToken: async () => "jwt_refreshed",
    })(next)(refreshReq as never);
    expect(refreshReq.header.get("Authorization")).toBe("Bearer jwt_refreshed");

    await expect(
      contextInterceptor({
        getToken: () => "jwt_1",
        getApiKey: () => "key_1",
      })(next)(fakeReq() as never),
    ).rejects.toThrow(/apenas uma credencial/);
  });
});

describe("redactingLogger", () => {
  it("redacts sensitive fields in request message when logging", async () => {
    const spy = vi.spyOn(console, "debug").mockImplementation(() => {});
    const interceptor = redactingLogger({ fields: ["password", "apiKey"] });
    const req = {
      ...fakeReq("CreateNote"),
      message: { title: "Olá", password: "123", nested: { apiKey: "secret" } },
    };

    await interceptor(async (r) => r as never)(req as never);
    expect(spy).toHaveBeenCalledOnce();
    expect(spy.mock.calls[0][1]).toEqual({
      title: "Olá",
      password: "[REDACTED]",
      nested: { apiKey: "[REDACTED]" },
    });
    spy.mockRestore();
  });
});

describe("errorInterceptor", () => {
  it("fires onUnauthenticated once across burst of Unauthenticated errors", async () => {
    const onUnauthenticated = vi.fn();
    const onError = vi.fn();
    const interceptor = errorInterceptor({ onUnauthenticated, onError });

    const handler = interceptor(async () => {
      throw new ConnectError("sessão expirada", Code.Unauthenticated);
    });

    await expect(handler(fakeReq() as never)).rejects.toThrow();
    await expect(handler(fakeReq() as never)).rejects.toThrow();

    expect(onUnauthenticated).toHaveBeenCalledOnce();
    expect(onError).not.toHaveBeenCalled();
  });

  it("forwards non-Unauthenticated errors to onError and matches isVexrsError", async () => {
    const onUnauthenticated = vi.fn();
    const onError = vi.fn();
    const interceptor = errorInterceptor({ onUnauthenticated, onError });

    const handler = interceptor(async () => {
      throw new ConnectError("sem permissão", Code.PermissionDenied);
    });

    let caught: unknown;
    try {
      await handler(fakeReq() as never);
    } catch (e) {
      caught = e;
    }

    expect(isVexrsError(caught)).toBe(true);
    expect(isVexrsError(caught, Code.PermissionDenied)).toBe(true);
    expect(isVexrsError(caught, Code.NotFound)).toBe(false);
    expect(onUnauthenticated).not.toHaveBeenCalled();
    expect(onError).toHaveBeenCalledOnce();
  });
});

describe("idempotencyInterceptor", () => {
  it("generates idempotency-key only for idempotent methods and preserves existing keys", async () => {
    let counter = 0;
    const interceptor = idempotencyInterceptor({
      getMethodPolicy: (m) =>
        m.name === "CreateNote" ? { idempotent: true } : { idempotent: false },
      generateKey: () => `key_0000000${++counter}`,
    });

    const reqCreate = fakeReq("CreateNote");
    const reqDelete = fakeReq("DeleteNote");
    const next = vi.fn(async (req) => req as never);

    await interceptor(next)(reqCreate as never);
    await interceptor(next)(reqCreate as never); // segunda chamada na mesma req reutiliza chave
    await interceptor(next)(reqDelete as never);

    expect(reqCreate.header.get(VEXRS_HEADERS.idempotencyKey)).toBe("key_00000001");
    expect(reqDelete.header.has(VEXRS_HEADERS.idempotencyKey)).toBe(false);
  });
});

describe("retryInterceptor", () => {
  it("retries idempotent/readOnly methods on transient errors and keeps the same idempotency-key", async () => {
    const sleeps: number[] = [];
    const seenKeys: string[] = [];
    let attempt = 0;

    const idem = idempotencyInterceptor({
      getMethodPolicy: () => ({ idempotent: true }),
      generateKey: () => "idem_key_123456",
    });
    const retry = retryInterceptor({
      getMethodPolicy: () => ({ idempotent: true }),
      maxAttempts: 3,
      baseDelayMs: 50,
      sleep: async (ms) => {
        sleeps.push(ms);
      },
    });

    const chain = retry(
      idem(async (req) => {
        attempt++;
        seenKeys.push(req.header.get(VEXRS_HEADERS.idempotencyKey) ?? "");
        if (attempt < 3) {
          throw new ConnectError("temporariamente indisponível", Code.Unavailable);
        }
        return { ok: true } as never;
      }),
    );

    const res = await chain(fakeReq("CreateNote") as never);
    expect(res).toEqual({ ok: true });
    expect(attempt).toBe(3);
    expect(seenKeys).toEqual(["idem_key_123456", "idem_key_123456", "idem_key_123456"]);
    expect(sleeps).toEqual([50, 100]);
  });

  it("never retries non-idempotent mutations", async () => {
    const retry = retryInterceptor({
      getMethodPolicy: () => ({ idempotent: false, readOnly: false }),
      maxAttempts: 3,
      sleep: async () => {},
    });

    const next = vi.fn(async () => {
      throw new ConnectError("falha transitória", Code.Unavailable);
    });

    await expect(retry(next)(fakeReq("DeleteNote") as never)).rejects.toThrow();
    expect(next).toHaveBeenCalledOnce();
  });

  it("respects retry-after metadata and never retries PermissionDenied", async () => {
    const sleeps: number[] = [];
    const retry = retryInterceptor({
      getMethodPolicy: () => ({ readOnly: true }),
      maxAttempts: 3,
      baseDelayMs: 10,
      sleep: async (ms) => {
        sleeps.push(ms);
      },
    });

    let calls = 0;
    await expect(
      retry(async () => {
        calls++;
        if (calls === 1) {
          throw new ConnectError(
            "rate limited",
            Code.ResourceExhausted,
            new Headers({ [VEXRS_HEADERS.retryAfter]: "2" }),
          );
        }
        throw new ConnectError("negado", Code.PermissionDenied);
      })(fakeReq("ListNotes") as never),
    ).rejects.toThrow();

    expect(calls).toBe(2);
    expect(sleeps).toEqual([2000]);
  });
});
