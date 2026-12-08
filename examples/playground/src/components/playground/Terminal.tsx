import { Link } from "@tanstack/react-router";
import { Copy, Loader, Lock, Shield, Trash2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { PlaygroundScenario } from "@/examples/types";
import { summarizeCredential, type LogLevel } from "@/lib/vexrs";
import { usePlayground } from "./PlaygroundContext";

type TerminalProps = {
  sessionId: string;
  scenario?: PlaygroundScenario | undefined;
  missing?: boolean;
};

export function Terminal({ sessionId, scenario, missing = false }: TerminalProps) {
  const {
    activeExample,
    config,
    updateConfig,
    setAuthPreset,
    sessions,
    setActiveSessionId,
    activateScenarioSession,
    appendLog,
    clearSessionLogs,
    setSessionRunning,
    transport,
    queryClient,
  } = usePlayground();

  useEffect(() => {
    if (missing) return;
    if (scenario) {
      activateScenarioSession(scenario.id, true);
    } else {
      setActiveSessionId(sessionId);
    }
  }, [missing, scenario, sessionId, activateScenarioSession, setActiveSessionId]);

  const [command, setCommand] = useState("");
  const [history, setHistory] = useState<string[]>([]);
  const [historyIdx, setHistoryIdx] = useState<number>(-1);
  const [copied, setCopied] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  const session = sessions[sessionId];
  const logs = session?.logs ?? [];
  const isRunning = session?.running ?? false;

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight });
  }, [logs.length]);

  const logToSession = (level: LogLevel, source: string, text: string) => {
    appendLog(sessionId, { level, source, text });
  };

  const runCommand = async (raw: string) => {
    const trimmed = raw.trim();
    if (!trimmed) return;

    setHistory((prev) => [trimmed, ...prev.slice(0, 29)]);
    setHistoryIdx(-1);

    appendLog(sessionId, {
      level: "INFO",
      source: "terminal::stdin",
      text: trimmed,
      userPrompt: true,
    });

    const [cmdRaw, ...rest] = trimmed.split(/\s+/);
    const cmd = (cmdRaw ?? "").toLowerCase();
    const argStr = rest.join(" ").trim();

    if (cmd === "clear") {
      clearSessionLogs(sessionId);
      return;
    }

    if (cmd === "help") {
      const exampleCmdLines = activeExample.commands.map(
        (c) => `  ${c.syntax.padEnd(25)} — ${c.description}`,
      );
      logToSession(
        "INFO",
        "vexrs::help",
        [
          "Comandos do Playground:",
          "  status                    — exibe exemplo ativo, org/tenant e credencial",
          "  org <nome>                — altera a organização ativa (ex.: org globex)",
          "  tenant <nome>             — altera o tenant ativo (ex.: tenant staging)",
          "  token <demo:user:role>    — ativa Bearer token (ex.: token demo:ana:admin)",
          "  apikey <key_id>           — ativa header x-api-key (ex.: apikey key_demo01)",
          "  anon                      — remove credenciais (modo anônimo)",
          "  clear                     — limpa os logs desta sessão",
          ...(exampleCmdLines.length > 0
            ? ["", `Comandos de '${activeExample.name}':`, ...exampleCmdLines]
            : []),
        ].join("\n"),
      );
      return;
    }

    if (cmd === "status") {
      logToSession(
        "INFO",
        "vexrs::context",
        `example=${activeExample.id} | api=${config.apiUrl} | ctx=${config.org}/${config.tenant} | auth=${summarizeCredential(config)}`,
      );
      return;
    }

    if (cmd === "org") {
      if (!argStr) {
        logToSession("WARN", "vexrs::context", "Uso: org <nome> (ex.: org globex).");
        return;
      }
      updateConfig({ org: argStr });
      return;
    }

    if (cmd === "tenant") {
      if (!argStr) {
        logToSession("WARN", "vexrs::context", "Uso: tenant <nome> (ex.: tenant staging).");
        return;
      }
      updateConfig({ tenant: argStr });
      return;
    }

    if (cmd === "token") {
      if (!argStr) {
        logToSession("WARN", "vexrs::auth", "Uso: token <demo:user:role>.");
        return;
      }
      setAuthPreset("bearer", argStr);
      return;
    }

    if (cmd === "apikey") {
      setAuthPreset("apikey", argStr || "key_demo01");
      return;
    }

    if (cmd === "anon" || cmd === "anonymous") {
      setAuthPreset("anonymous");
      return;
    }

    const exampleCmd = activeExample.commands.find((c) => c.name.toLowerCase() === cmd);
    if (exampleCmd) {
      await exampleCmd.run(argStr, {
        sessionId,
        config,
        transport,
        queryClient,
        log: logToSession,
        setRunning: (running) => setSessionRunning(sessionId, running),
        updateConfig,
      });
      return;
    }

    logToSession(
      "WARN",
      "vexrs::cli",
      `Comando desconhecido: '${cmd}'. Digite 'help' para listar comandos disponíveis.`,
    );
  };

  const handleCopyLogs = async () => {
    const formatted = logs
      .map((l) => `${l.time} ${l.level.padEnd(4)} ${l.source}: ${l.text}`)
      .join("\n");
    try {
      await navigator.clipboard.writeText(formatted);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard API may be unavailable in headless contexts.
    }
  };

  const sessionTitle = missing
    ? "Sessão não encontrada"
    : session?.title ?? scenario?.title ?? "Nova sessão";

  return (
    <main
      className="flex min-w-0 flex-1 flex-col bg-terminal-bg text-terminal-text"
      aria-label="Terminal"
    >
      <header className="flex h-[50px] shrink-0 items-center gap-2 border-b border-terminal-border/60 px-4 text-[12px] text-vexrs-control">
        <Lock className="size-3" strokeWidth={1.8} /> Privado{" "}
        <span className="text-[8px] text-terminal-muted">▶</span>
        <span className="truncate">{sessionTitle}</span>
        <span className="ml-auto hidden font-mono text-[11px] text-terminal-muted md:inline">
          {config.org}/{config.tenant} · {summarizeCredential(config)}
        </span>
        <button
          type="button"
          onClick={() => void handleCopyLogs()}
          title="Copiar logs da sessão"
          className="ml-2 inline-flex items-center gap-1 rounded-[5px] px-1.5 py-0.5 text-[11px] text-terminal-muted hover:bg-terminal-chip hover:text-white"
        >
          <Copy className="size-3" /> {copied ? "Copiado" : "Copiar"}
        </button>
        <button
          type="button"
          onClick={() => clearSessionLogs(sessionId)}
          title="Limpar logs da sessão"
          className="inline-flex items-center gap-1 rounded-[5px] px-1.5 py-0.5 text-[11px] text-terminal-muted hover:bg-terminal-chip hover:text-white"
        >
          <Trash2 className="size-3" /> Limpar
        </button>
        <span className="flex shrink-0 items-center gap-1.5 whitespace-nowrap text-[11px] text-terminal-muted">
          <Shield className="size-3" /> Sessão privada
        </span>
      </header>

      {missing ? (
        <div className="px-6 py-8 font-mono text-[12px]">
          <p className="mb-4">A sessão solicitada não está disponível.</p>
          <Link to="/" className="text-vexrs-link underline underline-offset-4">
            Voltar ao início
          </Link>
        </div>
      ) : (
        <section
          className="flex min-h-0 flex-1 flex-col px-5 sm:px-7"
          aria-label="Sessão do terminal"
        >
          <div
            ref={scrollRef}
            className="min-h-0 flex-1 overflow-y-auto py-5 font-mono text-[11.5px] leading-[22px] selection:bg-terminal-selection"
            role="log"
            aria-label="Saída do terminal"
          >
            {logs.map((entry) => (
              <TerminalLog
                key={entry.id}
                time={entry.time}
                level={entry.level}
                source={entry.source}
              >
                {entry.userPrompt ? (
                  <>
                    <span className="mr-2 text-vexrs-shield">&gt;</span>
                    {entry.text}
                  </>
                ) : (
                  entry.text
                )}
              </TerminalLog>
            ))}

            {isRunning && (
              <div className="mt-4 inline-flex items-center gap-1.5 rounded-[6px] bg-terminal-chip px-2 py-1 font-sans text-[11px]">
                <Loader className="size-3 animate-spin text-terminal-muted" />
                <span className="terminal-analyzing animate-[pgshimmer_1.6s_linear_infinite]">
                  Executando RPC
                </span>
              </div>
            )}
          </div>

          {activeExample.quickCommands.length > 0 && (
            <div className="flex shrink-0 flex-wrap items-center gap-1.5 pb-2">
              {activeExample.quickCommands.map((qc) => (
                <button
                  key={qc}
                  type="button"
                  onClick={() => void runCommand(qc)}
                  className="rounded-[5px] border border-terminal-border bg-terminal-chip px-2 py-0.5 font-mono text-[10.5px] text-terminal-muted transition-colors hover:border-vexrs-shield/60 hover:text-terminal-text"
                >
                  {qc}
                </button>
              ))}
            </div>
          )}

          <form
            onSubmit={(event) => {
              event.preventDefault();
              const next = command;
              setCommand("");
              void runCommand(next);
            }}
            className="shrink-0 border-t border-terminal-border py-1"
          >
            <div className="flex items-center gap-3 font-mono text-[12px]">
              <label htmlFor="terminal-command" className="shrink-0 text-vexrs-shield">
                vexrs &gt;
              </label>
              <input
                id="terminal-command"
                aria-label="Entrada do terminal"
                value={command}
                onChange={(event) => setCommand(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === "ArrowUp" && history.length > 0) {
                    event.preventDefault();
                    const nextIdx = Math.min(historyIdx + 1, history.length - 1);
                    setHistoryIdx(nextIdx);
                    setCommand(history[nextIdx] ?? "");
                  } else if (event.key === "ArrowDown") {
                    event.preventDefault();
                    if (historyIdx <= 0) {
                      setHistoryIdx(-1);
                      setCommand("");
                    } else {
                      const nextIdx = historyIdx - 1;
                      setHistoryIdx(nextIdx);
                      setCommand(history[nextIdx] ?? "");
                    }
                  }
                }}
                autoComplete="off"
                spellCheck={false}
                placeholder="Digite um comando ('help' lista todos)…"
                className="h-9 min-w-0 flex-1 bg-transparent text-terminal-text outline-hidden placeholder:text-terminal-muted focus-visible:ring-1 focus-visible:ring-vexrs-shield"
              />
              <span className="hidden text-[10px] text-terminal-muted sm:block">↵ Enter</span>
            </div>
          </form>
        </section>
      )}
    </main>
  );
}

function TerminalLog({
  time,
  level,
  source,
  children,
}: {
  time: string;
  level: LogLevel;
  source: string;
  children: React.ReactNode;
}) {
  const levelClass =
    level === "ERR"
      ? "text-vexrs-alert"
      : level === "WARN"
        ? "text-vexrs-warning"
        : "text-vexrs-shield";

  return (
    <div className="mb-1 grid grid-cols-[90px_36px_minmax(0,1fr)] items-start gap-x-3">
      <span className="text-terminal-faint">{time}</span>
      <span className={levelClass}>{level}</span>
      <p className="min-w-0 whitespace-pre-wrap break-words">
        <span className="mr-3 text-terminal-muted">{source}:</span>
        {children}
      </p>
    </div>
  );
}
