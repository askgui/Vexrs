import { Code, ConnectError } from "@connectrpc/connect";
import { describe, expect, it, vi } from "vitest";
import { contextInterceptor } from "./context.js";
import { errorInterceptor, isVexrsError } from "./errors.js";
import { VEXRS_HEADERS } from "./headers.js";

function fakeReq() {
  return {
    stream: false as const,
    url: "http://localhost/app.api.notes.v1.NotesService/ListNotes",
    init: {},
    header: new Headers(),
    contextValues: {} as never,
    service: {} as never,
    method: {} as never,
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
