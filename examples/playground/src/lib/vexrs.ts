import { Code, ConnectError, type Interceptor, type Transport } from "@connectrpc/connect";
import {
  contextInterceptor,
  createVexrsTransport,
  errorInterceptor,
  idempotencyInterceptor,
  isVexrsError,
  retryInterceptor,
} from "@vexrs/client";
import type { RpcTelemetryEvent } from "@/examples/types";

export type AuthMode = "bearer" | "apikey" | "anonymous";

export interface VexrsRuntimeConfig {
  apiUrl: string;
  org: string;
  tenant: string;
  authMode: AuthMode;
  bearerToken: string;
  apiKey: string;
}

export type LogLevel = "INFO" | "WARN" | "ERR";

export interface SessionLog {
  id: string;
  time: string;
  level: LogLevel;
  source: string;
  text: string;
  userPrompt?: boolean;
}

export interface PlaygroundAlert {
  id: string;
  title: string;
  detail: string;
  taskId: string;
  level: "warn" | "error";
}

declare global {
  interface Window {
    __VEXRS_API_URL__?: string;
  }
}

export function getDefaultApiUrl(): string {
  if (typeof window !== "undefined" && window.__VEXRS_API_URL__) {
    return window.__VEXRS_API_URL__;
  }
  return import.meta.env.VITE_API_URL ?? "http://127.0.0.1:8080";
}

export function formatTimeOffset(startMs: number, nowMs: number = Date.now()): string {
  const diff = Math.max(0, nowMs - startMs);
  const totalSeconds = Math.floor(diff / 1000);
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  const millis = diff % 1000;
  return `${String(hours).padStart(2, "0")}:${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}.${String(millis).padStart(3, "0")}`;
}

export function describeGrpcCode(code: Code): string {
  switch (code) {
    case Code.InvalidArgument:
      return "InvalidArgument (3)";
    case Code.NotFound:
      return "NotFound (5)";
    case Code.PermissionDenied:
      return "PermissionDenied (7)";
    case Code.Unauthenticated:
      return "Unauthenticated (16)";
    case Code.Unavailable:
      return "Unavailable (14)";
    case Code.Internal:
      return "Internal (13)";
    default:
      return `Code(${code})`;
  }
}

export function summarizeCredential(config: VexrsRuntimeConfig): string {
  if (config.authMode === "bearer") {
    return config.bearerToken ? `Bearer ${config.bearerToken}` : "(bearer vazio)";
  }
  if (config.authMode === "apikey") {
    return config.apiKey ? `x-api-key: ${config.apiKey}` : "(api-key vazia)";
  }
  return "(anonymous)";
}

export interface CreateTransportHooks {
  getConfig: () => VexrsRuntimeConfig;
  onLog: (entry: Omit<SessionLog, "id" | "time">) => void;
  onRpcEvent: (event: RpcTelemetryEvent) => void;
  onErrorCaptured: (formatted: string, error: ConnectError) => void;
  onSuccessCaptured: () => void;
}

export function createPlaygroundTransport(hooks: CreateTransportHooks): Transport {
  const telemetryInterceptor: Interceptor = (next) => async (req) => {
    const cfg = hooks.getConfig();
    const started = performance.now();
    const credLabel = summarizeCredential(cfg);
    hooks.onLog({
      level: "INFO",
      source: "vexrs::rpc",
      text: `-> ${req.method.name} | ctx=${cfg.org}/${cfg.tenant} | auth=${credLabel}`,
    });

    try {
      const res = await next(req);
      const elapsedMs = Math.round(performance.now() - started);
      hooks.onSuccessCaptured();
      hooks.onLog({
        level: "INFO",
        source: "vexrs::gate",
        text: `<- ${req.method.name} OK (${elapsedMs}ms)`,
      });

      const msg = res.message as Record<string, unknown> | undefined;
      const responseMeta: Record<string, unknown> = {};
      if (msg && Array.isArray(msg.notes)) {
        responseMeta.notesCount = msg.notes.length;
      }
      if (msg && msg.note && typeof msg.note === "object") {
        responseMeta.createdNoteId = (msg.note as { id?: string }).id;
      }

      hooks.onRpcEvent({
        method: req.method.name,
        org: cfg.org,
        tenant: cfg.tenant,
        authMode: cfg.authMode,
        credentialSummary: credLabel,
        ok: true,
        elapsedMs,
        responseMeta,
      });

      return res;
    } catch (err) {
      const elapsedMs = Math.round(performance.now() - started);
      const connectErr = ConnectError.from(err);
      const codeLabel = describeGrpcCode(connectErr.code);
      const rawMessage = connectErr.rawMessage || connectErr.message;

      hooks.onLog({
        level: connectErr.code === Code.Unavailable ? "WARN" : "ERR",
        source: "vexrs::gate",
        text: `<- ${req.method.name} ${codeLabel} (${elapsedMs}ms): ${rawMessage}`,
      });
      hooks.onErrorCaptured(`code=${connectErr.code}:${rawMessage}`, connectErr);
      hooks.onRpcEvent({
        method: req.method.name,
        org: cfg.org,
        tenant: cfg.tenant,
        authMode: cfg.authMode,
        credentialSummary: credLabel,
        ok: false,
        grpcCode: connectErr.code,
        errorMessage: rawMessage,
        elapsedMs,
      });
      throw err;
    }
  };

  return createVexrsTransport({
    baseUrl: hooks.getConfig().apiUrl,
    interceptors: [
      contextInterceptor({
        getToken: () => {
          const cfg = hooks.getConfig();
          return cfg.authMode === "bearer" && cfg.bearerToken ? cfg.bearerToken : undefined;
        },
        getApiKey: () => {
          const cfg = hooks.getConfig();
          return cfg.authMode === "apikey" && cfg.apiKey ? cfg.apiKey : undefined;
        },
        getContext: () => {
          const cfg = hooks.getConfig();
          return {
            org: cfg.org,
            tenant: cfg.tenant,
          };
        },
      }),
      idempotencyInterceptor({
        getMethodPolicy: (method) => ({
          idempotent: method.name === "CreateNote",
          readOnly: method.name === "ListNotes",
        }),
      }),
      retryInterceptor({
        getMethodPolicy: (method) => ({
          idempotent: method.name === "CreateNote",
          readOnly: method.name === "ListNotes",
        }),
        maxAttempts: 2,
      }),
      errorInterceptor(),
      telemetryInterceptor,
    ],
  });
}

export { isVexrsError };
