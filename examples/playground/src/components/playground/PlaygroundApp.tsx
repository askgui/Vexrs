import { Link, useLocation, useNavigate } from "@tanstack/react-router";
import {
  ArrowUpRight,
  Check,
  Home,
  Loader,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  SquarePen,
  Terminal as TerminalIcon,
  TriangleAlert,
  X,
} from "lucide-react";
import { useRef, useState, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import type { Kind, PlaygroundScenario } from "@/examples/types";
import { summarizeCredential } from "@/lib/vexrs";
import { ExamplePickerModal, SettingsModal } from "./Overlays";
import { PlaygroundProvider, usePlayground } from "./PlaygroundContext";

export function PlaygroundApp({ children }: { children: ReactNode }) {
  return (
    <PlaygroundProvider>
      <PlaygroundShell>{children}</PlaygroundShell>
    </PlaygroundProvider>
  );
}

function PlaygroundShell({ children }: { children: ReactNode }) {
  const {
    activeExample,
    done,
    sessions,
    recentSessionIds,
    alerts,
    dismissAlert,
    createNewSession,
    setSettingsOpen,
    setActiveSessionId,
  } = usePlayground();
  const pathname = useLocation({ select: (location) => location.pathname });
  const navigate = useNavigate();
  const remaining = Math.max(0, activeExample.scenarios.length - done.size);

  const handleNewTerminal = () => {
    const id = createNewSession();
    void navigate({ to: "/terminal/$taskId", params: { taskId: id } });
  };

  return (
    <div className="flex h-screen w-full overflow-hidden bg-[#0f0f0f] font-[Inter,ui-sans-serif,system-ui] text-[13px] text-[#ededed] antialiased">
      <aside className="flex w-[232px] shrink-0 flex-col bg-black" aria-label="Barra lateral">
        <div className="flex gap-1.5 px-2 pt-3">
          <button
            type="button"
            onClick={handleNewTerminal}
            className="flex h-8 flex-1 items-center justify-center gap-1.5 rounded-[8px] bg-[#171717] text-[13px] text-[#e5e5e5] hover:bg-[#1f1f1f]"
          >
            <SquarePen className="size-[14px]" strokeWidth={1.6} /> Novo terminal
          </button>
          <button
            type="button"
            onClick={() => setSettingsOpen(true)}
            aria-label="Ajustes"
            title="Ajustes do ambiente Vexrs"
            className="grid size-8 place-items-center rounded-[8px] bg-[#171717] text-[#9a9a9a] hover:bg-[#1f1f1f] hover:text-white"
          >
            <SlidersHorizontal className="size-[14px]" strokeWidth={1.6} />
          </button>
        </div>

        <nav
          className="mt-3 flex-1 overflow-y-auto px-2 pb-2 [scrollbar-width:none]"
          aria-label="Navegação principal"
        >
          <Link
            to="/"
            className={`flex h-8 w-full items-center gap-2 rounded-[8px] px-2 ${
              pathname === "/" ? "bg-[#282828]" : "hover:bg-[#161616]"
            }`}
          >
            <Home className="size-[14px] text-[#cfcfcf]" strokeWidth={1.6} /> Início
            {remaining > 0 && (
              <span className="ml-auto grid size-[15px] place-items-center rounded-full bg-[#4a86f0] text-[9px] font-semibold text-white">
                {remaining}
              </span>
            )}
          </Link>

          <Section label="Precisa de você" />
          {alerts.length === 0 ? (
            <div className="px-2 py-1 text-[11.5px] text-[#666]">Nenhum bloqueio ativo</div>
          ) : (
            <div className="space-y-1">
              {alerts.map((alert) => (
                <div
                  key={alert.id}
                  className="group flex items-start gap-1.5 rounded-[8px] px-2 py-1.5 hover:bg-[#161616]"
                >
                  <Link
                    to="/terminal/$taskId"
                    params={{ taskId: alert.taskId }}
                    onClick={() => setActiveSessionId(alert.taskId)}
                    className="flex min-w-0 flex-1 gap-2"
                  >
                    <TriangleAlert
                      className={`mt-0.5 size-[14px] shrink-0 ${
                        alert.level === "error" ? "text-vexrs-alert" : "text-vexrs-warning"
                      }`}
                      strokeWidth={1.6}
                    />
                    <div className="min-w-0">
                      <div className="truncate">{alert.title}</div>
                      <div className="truncate text-[11px] text-[#7a7a7a]">{alert.detail}</div>
                    </div>
                  </Link>
                  <button
                    type="button"
                    aria-label="Dispensar alerta"
                    onClick={() => dismissAlert(alert.id)}
                    className="mt-0.5 hidden text-[#666] hover:text-white group-hover:block"
                  >
                    <X className="size-3" />
                  </button>
                </div>
              ))}
            </div>
          )}

          <Section label="Recentes" />
          {recentSessionIds.length === 0 ? (
            <div className="px-2 py-1 text-[11.5px] text-[#666]">
              Nenhuma sessão aberta
            </div>
          ) : (
            <div className="space-y-0.5">
              {recentSessionIds.map((id) => {
                const session = sessions[id];
                if (!session) return null;
                const isActiveRoute = pathname === `/terminal/${id}`;
                return (
                  <Link
                    key={id}
                    to="/terminal/$taskId"
                    params={{ taskId: id }}
                    onClick={() => setActiveSessionId(id)}
                    className={`flex h-8 w-full items-center gap-2 rounded-[8px] px-2 text-left ${
                      isActiveRoute ? "bg-[#282828]" : "hover:bg-[#161616]"
                    }`}
                  >
                    {session.running ? (
                      <Loader
                        className="size-3 shrink-0 animate-spin text-vexrs-shield [animation-duration:1.6s]"
                        strokeWidth={1.8}
                      />
                    ) : (
                      <span className="grid size-3 shrink-0 place-items-center">
                        <span className="size-1.5 rounded-full bg-[#555]" />
                      </span>
                    )}
                    <span className="truncate">{session.title}</span>
                  </Link>
                );
              })}
            </div>
          )}
        </nav>
      </aside>

      {children}
      <ExamplePickerModal />
      <SettingsModal />
    </div>
  );
}

const Glyph = ({ k }: { k: Kind }) =>
  k === "slack" ? (
    <Shield className="size-3 shrink-0 text-vexrs-shield" strokeWidth={1.8} />
  ) : (
    <TriangleAlert className="size-3 shrink-0 text-vexrs-warning" strokeWidth={1.8} />
  );

function Avatar({ name }: { name: string }) {
  const bg =
    name === "Auth"
      ? "linear-gradient(135deg,#c9a27e,#6b4f3a)"
      : name === "Scope"
        ? "linear-gradient(135deg,#7ba892,#2e4d3f)"
        : "linear-gradient(135deg,#8aa0b8,#3b4a5c)";
  return (
    <div
      className="grid size-7 shrink-0 place-items-center rounded-[6px] text-[11px] font-medium text-white"
      style={{ background: bg }}
    >
      {name.charAt(0).toUpperCase()}
    </div>
  );
}

function EnvironmentStrip({ onOpenSettings }: { onOpenSettings: () => void }) {
  const { config, lastError, serverReachable } = usePlayground();

  return (
    <div className="mb-5 rounded-[9px] border border-[#232326] bg-[#141416] px-3.5 py-2.5 text-[11.5px]">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="flex items-center gap-1.5 font-medium text-[#e5e5e5]">
          <span
            className={`size-1.5 rounded-full ${
              serverReachable === true
                ? "bg-emerald-400"
                : serverReachable === false
                  ? "bg-vexrs-alert"
                  : "bg-[#666]"
            }`}
          />
          {config.org}/{config.tenant}
        </span>
        <span className="font-mono text-[11px] text-[#a8a8a8]">
          {summarizeCredential(config)}
        </span>
        <button
          type="button"
          onClick={onOpenSettings}
          className="ml-auto text-[11px] text-vexrs-link hover:underline"
        >
          Alterar ambiente
        </button>
      </div>
      {serverReachable === false && (
        <div className="mt-2 rounded-[6px] border border-vexrs-warning/30 bg-vexrs-warning/10 px-2.5 py-1.5 text-[11px] text-[#e5d5b5]">
          Servidor offline em <code className="font-mono">{config.apiUrl}</code>. Suba com{" "}
          <code className="font-mono">cargo run -p notes-server</code> para executar chamadas reais.
        </div>
      )}
      {lastError && serverReachable !== false && (
        <div
          role="alert"
          className="mt-2 flex items-center gap-1.5 rounded-[6px] border border-vexrs-alert/30 bg-vexrs-alert/10 px-2.5 py-1.5 font-mono text-[11px] text-[#f2b8ad]"
        >
          <ShieldAlert className="size-3.5 shrink-0 text-vexrs-alert" />
          <span className="truncate">{lastError}</span>
        </div>
      )}
    </div>
  );
}

export function PlaygroundHome() {
  const {
    activeExample,
    setActiveExampleId,
    done,
    toggleDone,
    activateScenarioSession,
    setExamplePickerOpen,
    setSettingsOpen,
  } = usePlayground();
  const [hover, setHover] = useState<string | null>(activeExample.scenarios[0]?.id ?? null);
  const feedRef = useRef<HTMLDivElement>(null);

  const scrollTo = (id: string) => {
    setHover(id);
    requestAnimationFrame(() => {
      feedRef.current
        ?.querySelector(`[data-card="${id}"]`)
        ?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  };

  if (activeExample.renderFullView) {
    return (
      <div className="relative flex min-w-0 flex-1">
        <Button
          variant="ghost"
          size="icon"
          aria-label="Selecionar exemplo"
          title="Selecionar exemplo do Playground"
          onClick={() => setExamplePickerOpen(true)}
          className="absolute right-4 top-3.5 z-10 size-auto rounded-none p-0 text-vexrs-control hover:bg-transparent hover:text-vexrs-control-hover [&_svg]:size-[13px]"
        >
          <SquarePen strokeWidth={1.6} />
        </Button>
        {activeExample.renderFullView(() => setActiveExampleId("notes"))}
      </div>
    );
  }

  return (
    <main className="relative flex min-w-0 flex-1">
      <Button
        variant="ghost"
        size="icon"
        aria-label="Selecionar exemplo"
        title="Selecionar exemplo do Playground"
        onClick={() => setExamplePickerOpen(true)}
        className="absolute right-4 top-3.5 z-10 size-auto rounded-none p-0 text-vexrs-control hover:bg-transparent hover:text-vexrs-control-hover [&_svg]:size-[13px]"
      >
        <SquarePen strokeWidth={1.6} />
      </Button>

      <section className="w-[330px] shrink-0 pl-7 pr-4 pt-[74px]">
        <h1 className="text-[27px] font-normal tracking-[-0.02em] text-[#f2f2f2]">
          Playground <span className="text-[#8c8c8c]">Vexrs</span>
        </h1>
        <p className="mt-2.5 text-[14px] leading-[22px] text-[#bdbdbd]">{activeExample.name}</p>

        <ul className="mt-6 -mx-2 space-y-[9px]">
          {activeExample.scenarios.map((scenario) => {
            const isVerified = done.has(scenario.id);
            return (
              <li key={scenario.id}>
                <button
                  type="button"
                  onMouseEnter={() => setHover(scenario.id)}
                  onClick={() => scrollTo(scenario.id)}
                  className={`flex h-9 w-full items-center gap-3 rounded-[8px] px-2.5 text-left text-[13px] transition-colors ${
                    hover === scenario.id ? "bg-[#1c1c1c]" : "hover:bg-[#171717]"
                  }`}
                >
                  {isVerified ? (
                    <span className="grid size-5 shrink-0 place-items-center rounded-full bg-emerald-500/20">
                      <Check className="size-3 text-emerald-400" strokeWidth={2.4} />
                    </span>
                  ) : (
                    <span className="grid size-5 shrink-0 place-items-center">
                      <Glyph k={scenario.kind} />
                    </span>
                  )}
                  <span
                    className={`truncate ${
                      isVerified ? "text-[#a8a8a8]" : "text-[#e2e2e2]"
                    }`}
                  >
                    {scenario.title}
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      </section>

      <section
        ref={feedRef}
        className="min-w-0 flex-1 overflow-y-auto pb-24 pl-4 pr-8 pt-[50px] [scrollbar-width:none] [mask-image:linear-gradient(to_bottom,transparent,#000_24px,#000_92%,transparent)]"
      >
        <EnvironmentStrip onOpenSettings={() => setSettingsOpen(true)} />

        {activeExample.scenarios.map((scenario) => (
          <Card
            key={scenario.id}
            scenario={scenario}
            verified={done.has(scenario.id)}
            onOpenLogs={() => activateScenarioSession(scenario.id, true)}
            onToggleVerified={() => toggleDone(scenario.id)}
          />
        ))}
      </section>
    </main>
  );
}

function Section({ label }: { label: string }) {
  return <div className="mb-1 mt-4 px-2 text-[12px] text-[#7a7a7a]">{label}</div>;
}

function Card({
  scenario,
  verified,
  onOpenLogs,
  onToggleVerified,
}: {
  scenario: PlaygroundScenario;
  verified: boolean;
  onOpenLogs: () => void;
  onToggleVerified: () => void;
}) {
  return (
    <div data-card={scenario.id} className="group mb-12 scroll-mt-4">
      <div className="flex h-[38px] items-center gap-2.5 rounded-[8px] bg-[#1a1a1d] px-3 text-[14px] text-[#f0f0f0]">
        <Glyph k={scenario.kind} />
        <span className="truncate">{scenario.title}</span>
        {verified && (
          <span className="ml-auto inline-flex shrink-0 items-center gap-1 rounded-[5px] bg-emerald-500/15 px-1.5 py-0.5 text-[10.5px] font-medium text-emerald-300">
            <Check className="size-3" strokeWidth={2.4} /> Verificado
          </span>
        )}
      </div>

      {scenario.kind === "slack" ? (
        <>
          <div className="mt-3 flex items-center px-3 text-[12px] text-[#d0d0d0]">
            {scenario.channel} {scenario.who}
            <Link
              to="/terminal/$taskId"
              params={{ taskId: scenario.id }}
              onClick={onOpenLogs}
              className="ml-auto flex items-center text-[11px] text-[#8a8a8a] underline underline-offset-2 hover:text-white"
            >
              Logs <ArrowUpRight className="size-3" />
            </Link>
          </div>
          <div className="mt-3 flex gap-2.5 px-3">
            <Avatar name={scenario.author ?? "Vexrs"} />
            <div className="text-[12px] leading-[17px]">
              <div className="text-[#e5e5e5]">{scenario.author}</div>
              <div className="text-[#d0d0d0]">{scenario.summary}</div>
            </div>
          </div>
        </>
      ) : (
        <>
          <div className="mt-3 flex gap-4 px-3">
            <div className="w-6 text-center leading-none">
              <div className="text-[8px] uppercase text-[#8a8a8a]">rpc</div>
              <div className="my-1 flex h-[15px] justify-center">
                <Shield className="size-[15px]" strokeWidth={1.6} />
              </div>
              <div className="text-[8px] uppercase text-[#8a8a8a]">log</div>
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1 text-[12px] text-[#e5e5e5]">
                {scenario.event?.rocket && <TriangleAlert className="size-3 text-vexrs-alert" />}
                {scenario.event?.name} →
                <Link
                  to="/terminal/$taskId"
                  params={{ taskId: scenario.id }}
                  onClick={onOpenLogs}
                  className="ml-auto flex items-center text-[11px] text-[#8a8a8a] underline underline-offset-2 hover:text-white"
                >
                  Logs <ArrowUpRight className="size-3" />
                </Link>
              </div>
              <div className="mt-1.5 text-[11.5px] text-[#a8a8a8]">{scenario.event?.when}</div>
              <div className="mt-2.5 flex flex-wrap gap-1.5">
                {scenario.event?.tags.map((tag) => (
                  <span
                    key={tag}
                    className="rounded-[5px] bg-[#1c1c1f] px-1.5 py-[3px] text-[10.5px] text-[#cfcfcf]"
                  >
                    {tag}
                  </span>
                ))}
                {scenario.event?.more && (
                  <span className="rounded-[5px] border border-[#2a2a2a] px-1.5 py-[2px] text-[10.5px] text-[#a8a8a8]">
                    +{scenario.event.more} mais
                  </span>
                )}
              </div>
            </div>
          </div>
          <p className="mt-4 px-3 text-[12px] text-[#bdbdbd]">{scenario.event?.note}</p>
        </>
      )}

      {scenario.renderWidget()}

      <div className="mt-3 flex items-center gap-4 px-3 pb-1">
        <Link
          to="/terminal/$taskId"
          params={{ taskId: scenario.id }}
          onClick={onOpenLogs}
          className="-mx-1.5 inline-flex items-center gap-1.5 rounded-[6px] px-1.5 py-1 text-[12px] font-medium text-[#ededed] hover:bg-[#222]"
        >
          <TerminalIcon className="size-[13px] text-[#9a9a9a]" strokeWidth={1.7} />
          {scenario.actionLabel}
        </Link>
        <button
          type="button"
          onClick={onToggleVerified}
          className="inline-flex items-center gap-1 rounded-[6px] px-1.5 py-1 text-[11.5px] text-[#8a8a8a] hover:bg-[#1c1c1f] hover:text-white"
        >
          <Check className="size-[13px]" strokeWidth={1.8} />
          {verified ? "Desmarcar" : "Marcar concluído"}
        </button>
      </div>
    </div>
  );
}
