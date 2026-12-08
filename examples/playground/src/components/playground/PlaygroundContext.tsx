import { Code, ConnectError, type Transport } from "@connectrpc/connect";
import { QueryClient } from "@tanstack/react-query";
import { VexrsProvider } from "@vexrs/react";
import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { getExampleById, type ExampleId } from "@/examples/registry";
import type {
  ExampleProgressTracker,
  PlaygroundExampleDefinition,
  PlaygroundScenario,
  RpcTelemetryEvent,
} from "@/examples/types";
import {
  createPlaygroundTransport,
  describeGrpcCode,
  formatTimeOffset,
  getDefaultApiUrl,
  summarizeCredential,
  type AuthMode,
  type PlaygroundAlert,
  type SessionLog,
  type VexrsRuntimeConfig,
} from "@/lib/vexrs";

export interface TerminalSession {
  id: string;
  title: string;
  taskId?: string;
  createdAt: number;
  running: boolean;
  logs: SessionLog[];
}

export interface PlaygroundState {
  activeExampleId: ExampleId;
  activeExample: PlaygroundExampleDefinition;
  setActiveExampleId: (id: ExampleId) => void;
  config: VexrsRuntimeConfig;
  updateConfig: (patch: Partial<VexrsRuntimeConfig>) => void;
  setAuthPreset: (mode: AuthMode, value?: string) => void;
  lastError: string | null;
  clearLastError: () => void;
  serverReachable: boolean | null;
  done: Set<string>;
  toggleDone: (taskId: string) => void;
  sessions: Record<string, TerminalSession>;
  recentSessionIds: string[];
  activeSessionId: string | null;
  setActiveSessionId: (id: string) => void;
  activateScenarioSession: (scenarioId: string, revealInRecents?: boolean) => string;
  createNewSession: () => string;
  appendLog: (sessionId: string, entry: Omit<SessionLog, "id" | "time">) => void;
  clearSessionLogs: (sessionId: string) => void;
  setSessionRunning: (sessionId: string, running: boolean) => void;
  alerts: PlaygroundAlert[];
  dismissAlert: (id: string) => void;
  transport: Transport;
  queryClient: QueryClient;
  isExamplePickerOpen: boolean;
  setExamplePickerOpen: (open: boolean) => void;
  isSettingsOpen: boolean;
  setSettingsOpen: (open: boolean) => void;
}

const PlaygroundContext = createContext<PlaygroundState | null>(null);

export function usePlayground(): PlaygroundState {
  const ctx = useContext(PlaygroundContext);
  if (!ctx) {
    throw new Error("usePlayground must be used inside PlaygroundProvider");
  }
  return ctx;
}

function buildScenarioBootLogs(
  scenario: PlaygroundScenario,
  config: VexrsRuntimeConfig,
  createdAt: number,
): SessionLog[] {
  return [
    {
      id: `${scenario.id}-boot-1`,
      time: formatTimeOffset(createdAt, createdAt),
      level: "INFO",
      source: "vexrs::session",
      text: `Cenário ${scenario.title} | ctx=${config.org}/${config.tenant} | auth=${summarizeCredential(config)}`,
    },
  ];
}

function buildEmptySessionLogs(
  sessionId: string,
  exampleName: string,
  config: VexrsRuntimeConfig,
  createdAt: number,
): SessionLog[] {
  return [
    {
      id: `${sessionId}-boot-1`,
      time: formatTimeOffset(createdAt, createdAt),
      level: "INFO",
      source: "vexrs::session",
      text: `Sessão ${sessionId} (${exampleName}) | ctx=${config.org}/${config.tenant} | auth=${summarizeCredential(config)}`,
    },
  ];
}

export function PlaygroundProvider({ children }: { children: ReactNode }) {
  const [activeExampleId, setActiveExampleId] = useState<ExampleId>("notes");
  const [isExamplePickerOpen, setExamplePickerOpen] = useState(false);
  const [isSettingsOpen, setSettingsOpen] = useState(false);

  const [config, setConfig] = useState<VexrsRuntimeConfig>(() => ({
    apiUrl: getDefaultApiUrl(),
    org: "acme",
    tenant: "prod",
    authMode: "bearer",
    bearerToken: "demo:ana:member",
    apiKey: "key_demo01",
  }));

  const [lastError, setLastError] = useState<string | null>(null);
  const [serverReachable, setServerReachable] = useState<boolean | null>(null);
  const [done, setDone] = useState<Set<string>>(() => new Set());
  const [sessions, setSessions] = useState<Record<string, TerminalSession>>({});
  const [recentSessionIds, setRecentSessionIds] = useState<string[]>([]);
  const [activeSessionId, setActiveSessionIdState] = useState<string | null>(null);
  const [alerts, setAlerts] = useState<PlaygroundAlert[]>([]);

  const configRef = useRef<VexrsRuntimeConfig>(config);
  configRef.current = config;

  const activeExampleRef = useRef<ExampleId>(activeExampleId);
  activeExampleRef.current = activeExampleId;

  const activeSessionRef = useRef<string | null>(activeSessionId);
  activeSessionRef.current = activeSessionId;

  const trackerRef = useRef<ExampleProgressTracker>({
    orgsWithNotesSeen: [],
    testedAuthModes: [],
  });

  const sessionCounterRef = useRef(1);
  const logSeqRef = useRef(1);

  const activeExample = useMemo(() => getExampleById(activeExampleId), [activeExampleId]);

  const queryClient = useMemo(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: { retry: false },
          mutations: { retry: false },
        },
      }),
    [],
  );

  const appendLog = useCallback((sessionId: string, entry: Omit<SessionLog, "id" | "time">) => {
    const now = Date.now();
    const example = getExampleById(activeExampleRef.current);
    setSessions((prev) => {
      const existing = prev[sessionId];
      if (!existing) {
        const scenario = example.scenarios.find((s) => s.id === sessionId);
        const baseLogs = scenario
          ? buildScenarioBootLogs(scenario, configRef.current, now)
          : buildEmptySessionLogs(sessionId, example.name, configRef.current, now);
        const nextLog: SessionLog = {
          ...entry,
          id: `log-${logSeqRef.current++}`,
          time: formatTimeOffset(now, now),
        };
        return {
          ...prev,
          [sessionId]: {
            id: sessionId,
            title: scenario?.title ?? `Sessão ${sessionId}`,
            taskId: scenario?.id,
            createdAt: now,
            running: false,
            logs: [...baseLogs, nextLog],
          },
        };
      }

      const nextLog: SessionLog = {
        ...entry,
        id: `log-${logSeqRef.current++}`,
        time: formatTimeOffset(existing.createdAt, now),
      };
      return {
        ...prev,
        [sessionId]: {
          ...existing,
          logs: [...existing.logs, nextLog],
        },
      };
    });
  }, []);

  const setActiveSessionId = useCallback((id: string) => {
    activeSessionRef.current = id;
    setActiveSessionIdState(id);
  }, []);

  const activateScenarioSession = useCallback(
    (scenarioId: string, revealInRecents = true): string => {
      const now = Date.now();
      const example = getExampleById(activeExampleRef.current);
      const scenario = example.scenarios.find((s) => s.id === scenarioId);
      setSessions((prev) => {
        if (prev[scenarioId]) return prev;
        return {
          ...prev,
          [scenarioId]: {
            id: scenarioId,
            title: scenario?.title ?? `Cenário ${scenarioId}`,
            taskId: scenario?.id,
            createdAt: now,
            running: false,
            logs: scenario
              ? buildScenarioBootLogs(scenario, configRef.current, now)
              : buildEmptySessionLogs(scenarioId, example.name, configRef.current, now),
          },
        };
      });
      if (revealInRecents) {
        setRecentSessionIds((prev) => [scenarioId, ...prev.filter((id) => id !== scenarioId)]);
      }
      activeSessionRef.current = scenarioId;
      setActiveSessionIdState(scenarioId);
      return scenarioId;
    },
    [],
  );

  const createNewSession = useCallback((): string => {
    const now = Date.now();
    const example = getExampleById(activeExampleRef.current);
    const num = sessionCounterRef.current++;
    const id = `s${num}`;
    const title = `Sessão #${num} · ${configRef.current.org}/${configRef.current.tenant}`;
    setSessions((prev) => ({
      ...prev,
      [id]: {
        id,
        title,
        createdAt: now,
        running: false,
        logs: buildEmptySessionLogs(id, example.name, configRef.current, now),
      },
    }));
    setRecentSessionIds((prev) => [id, ...prev]);
    activeSessionRef.current = id;
    setActiveSessionIdState(id);
    return id;
  }, []);

  const clearSessionLogs = useCallback((sessionId: string) => {
    const now = Date.now();
    setSessions((prev) => {
      const existing = prev[sessionId];
      if (!existing) return prev;
      return {
        ...prev,
        [sessionId]: {
          ...existing,
          createdAt: now,
          logs: [
            {
              id: `log-${logSeqRef.current++}`,
              time: "00:00:00.000",
              level: "INFO",
              source: "vexrs::session",
              text: "Logs desta sessão limpos.",
            },
          ],
        },
      };
    });
  }, []);

  const setSessionRunning = useCallback((sessionId: string, running: boolean) => {
    setSessions((prev) => {
      const existing = prev[sessionId];
      if (!existing) return prev;
      return {
        ...prev,
        [sessionId]: {
          ...existing,
          running,
        },
      };
    });
  }, []);

  const toggleDone = useCallback((taskId: string) => {
    setDone((prev) => {
      const next = new Set(prev);
      if (next.has(taskId)) {
        next.delete(taskId);
      } else {
        next.add(taskId);
      }
      return next;
    });
  }, []);

  const clearLastError = useCallback(() => {
    setLastError(null);
  }, []);

  const dismissAlert = useCallback((id: string) => {
    setAlerts((prev) => prev.filter((a) => a.id !== id));
  }, []);

  const handleRpcEvent = useCallback((event: RpcTelemetryEvent) => {
    const example = getExampleById(activeExampleRef.current);
    if (!example.evaluateCompletion) return;
    const outcome = example.evaluateCompletion(event, trackerRef.current);
    trackerRef.current = outcome.tracker;
    if (outcome.completedIds.length > 0) {
      setDone((prev) => {
        const next = new Set(prev);
        for (const id of outcome.completedIds) {
          next.add(id);
        }
        return next;
      });
    }
  }, []);

  const handleErrorCaptured = useCallback((formatted: string, error: ConnectError) => {
    setLastError(formatted);
    if (error.code === Code.Unavailable) {
      setServerReachable(false);
    } else {
      setServerReachable(true);
    }

    const codeLabel = describeGrpcCode(error.code);
    const targetSession = activeSessionRef.current || "t6";
    setAlerts((prev) => {
      const nextAlert: PlaygroundAlert =
        error.code === Code.Unavailable
          ? {
              id: "server-offline",
              title: "notes-server offline",
              detail: `Não foi possível conectar em ${configRef.current.apiUrl}`,
              taskId: targetSession,
              level: "warn",
            }
          : {
              id: "runtime-last-error",
              title: `Bloqueio: ${codeLabel}`,
              detail: error.rawMessage || error.message,
              taskId: targetSession,
              level: "error",
            };
      return [
        nextAlert,
        ...prev.filter((a) => a.id !== nextAlert.id),
      ];
    });
  }, []);

  const handleSuccessCaptured = useCallback(() => {
    setServerReachable(true);
    setLastError(null);
    setAlerts((prev) =>
      prev.filter((a) => a.id !== "server-offline" && a.id !== "runtime-last-error"),
    );
  }, []);

  const transport = useMemo(
    () =>
      createPlaygroundTransport({
        getConfig: () => configRef.current,
        onLog: (entry) => {
          const fallbackScenario = getExampleById(activeExampleRef.current).scenarios[2]?.id ?? "t3";
          const targetSession = activeSessionRef.current || fallbackScenario;
          appendLog(targetSession, entry);
        },
        onRpcEvent: handleRpcEvent,
        onErrorCaptured: handleErrorCaptured,
        onSuccessCaptured: handleSuccessCaptured,
      }),
    // Rebuild transport when apiUrl changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [config.apiUrl, appendLog, handleRpcEvent, handleErrorCaptured, handleSuccessCaptured],
  );

  const updateConfig = useCallback(
    (patch: Partial<VexrsRuntimeConfig>) => {
      const next = { ...configRef.current, ...patch };
      configRef.current = next;
      setConfig(next);
      setLastError(null);
      if (activeSessionRef.current) {
        appendLog(activeSessionRef.current, {
          level: "INFO",
          source: "vexrs::context",
          text: `Contexto atualizado -> ${next.org}/${next.tenant} | auth=${summarizeCredential(next)}`,
        });
      }
      if (next.org === "forbidden") {
        setAlerts((prev) => [
          {
            id: "forbidden-org",
            title: "Organização 'forbidden' ativa",
            detail: "DemoContextResolver negará chamadas neste contexto.",
            taskId: "t6",
            level: "warn",
          },
          ...prev.filter((a) => a.id !== "forbidden-org"),
        ]);
      } else {
        setAlerts((prev) => prev.filter((a) => a.id !== "forbidden-org"));
      }
      void queryClient.invalidateQueries();
    },
    [appendLog, queryClient],
  );

  const setAuthPreset = useCallback(
    (mode: AuthMode, value?: string) => {
      if (mode === "bearer") {
        updateConfig({
          authMode: "bearer",
          bearerToken: value ?? configRef.current.bearerToken,
        });
      } else if (mode === "apikey") {
        updateConfig({
          authMode: "apikey",
          apiKey: value ?? configRef.current.apiKey,
        });
      } else {
        updateConfig({ authMode: "anonymous" });
      }
    },
    [updateConfig],
  );

  const value: PlaygroundState = {
    activeExampleId,
    activeExample,
    setActiveExampleId,
    config,
    updateConfig,
    setAuthPreset,
    lastError,
    clearLastError,
    serverReachable,
    done,
    toggleDone,
    sessions,
    recentSessionIds,
    activeSessionId,
    setActiveSessionId,
    activateScenarioSession,
    createNewSession,
    appendLog,
    clearSessionLogs,
    setSessionRunning,
    alerts,
    dismissAlert,
    transport,
    queryClient,
    isExamplePickerOpen,
    setExamplePickerOpen,
    isSettingsOpen,
    setSettingsOpen,
  };

  return (
    <PlaygroundContext.Provider value={value}>
      <VexrsProvider transport={transport} queryClient={queryClient}>
        {children}
      </VexrsProvider>
    </PlaygroundContext.Provider>
  );
}
