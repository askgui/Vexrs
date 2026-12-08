import type { Code, Transport } from "@connectrpc/connect";
import type { QueryClient } from "@tanstack/react-query";
import type { ReactNode } from "react";
import type { LogLevel, VexrsRuntimeConfig } from "@/lib/vexrs";

export type Kind = "slack" | "cal";

export interface RpcTelemetryEvent {
  method: string;
  org: string;
  tenant: string;
  authMode: VexrsRuntimeConfig["authMode"];
  credentialSummary: string;
  ok: boolean;
  grpcCode?: Code;
  errorMessage?: string;
  elapsedMs: number;
  responseMeta?: Record<string, unknown>;
}

export interface TerminalCommandRuntime {
  sessionId: string;
  config: VexrsRuntimeConfig;
  transport: Transport;
  queryClient: QueryClient;
  log: (level: LogLevel, source: string, text: string) => void;
  setRunning: (running: boolean) => void;
  updateConfig: (patch: Partial<VexrsRuntimeConfig>) => void;
}

export interface ExampleTerminalCommand {
  name: string;
  syntax: string;
  description: string;
  run: (args: string, runtime: TerminalCommandRuntime) => Promise<void>;
}

export interface PlaygroundScenario {
  id: string;
  kind: Kind;
  title: string;
  actionLabel: string;
  who?: string;
  channel?: "@" | "#";
  author?: string;
  summary?: string;
  event?: {
    name: string;
    when: string;
    tags: string[];
    more?: number;
    note: string;
    rocket?: boolean;
  };
  renderWidget: () => ReactNode;
}

export interface ExampleProgressTracker {
  orgsWithNotesSeen: string[];
  testedAuthModes: string[];
  lastCreatedAuthor?: string;
}

export interface PlaygroundExampleDefinition {
  id: string;
  name: string;
  tagline: string;
  serviceName: string;
  protoPath: string;
  available: boolean;
  badge: string;
  description: string;
  scenarios: PlaygroundScenario[];
  commands: ExampleTerminalCommand[];
  quickCommands: string[];
  evaluateCompletion?: (
    event: RpcTelemetryEvent,
    tracker: ExampleProgressTracker,
  ) => {
    completedIds: string[];
    tracker: ExampleProgressTracker;
  };
  renderFullView?: (onBackToDefault: () => void) => ReactNode;
}
