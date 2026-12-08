import { BookOpen, Check, Layers, Server, SlidersHorizontal, X } from "lucide-react";
import { PLAYGROUND_EXAMPLES, type ExampleId } from "@/examples/registry";
import type { AuthMode } from "@/lib/vexrs";
import { usePlayground } from "./PlaygroundContext";

export function ExamplePickerModal() {
  const {
    activeExampleId,
    setActiveExampleId,
    isExamplePickerOpen,
    setExamplePickerOpen,
    config,
    serverReachable,
  } = usePlayground();

  if (!isExamplePickerOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-end bg-black/60 p-4 pt-12 backdrop-blur-[1px]"
      onClick={() => setExamplePickerOpen(false)}
      role="dialog"
      aria-modal="true"
      aria-label="Selecionar exemplo do Playground"
    >
      <div
        className="w-full max-w-[440px] rounded-[12px] border border-[#2a2a2a] bg-[#141416] p-4 text-[#ededed] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-[#242426] pb-3">
          <div className="flex items-center gap-2">
            <Layers className="size-4 text-vexrs-shield" strokeWidth={1.8} />
            <div>
              <h2 className="text-[13px] font-medium text-[#f2f2f2]">Catálogo do Playground</h2>
              <p className="text-[11px] text-[#8c8c8c]">
                Escolha qual exemplo ou referência carregar na interface
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setExamplePickerOpen(false)}
            aria-label="Fechar seletor de exemplos"
            className="grid size-7 place-items-center rounded-[6px] text-[#8c8c8c] hover:bg-[#1f1f22] hover:text-white"
          >
            <X className="size-3.5" />
          </button>
        </div>

        <div className="mt-3 space-y-2">
          {PLAYGROUND_EXAMPLES.map((ex) => {
            const isSelected = ex.available && activeExampleId === ex.id;
            return (
              <button
                key={ex.id}
                type="button"
                disabled={!ex.available}
                onClick={() => {
                  if (!ex.available) return;
                  setActiveExampleId(ex.id as ExampleId);
                  setExamplePickerOpen(false);
                }}
                className={`w-full rounded-[9px] border p-3 text-left transition-colors ${
                  isSelected
                    ? "border-vexrs-shield/60 bg-[#1a1c22]"
                    : ex.available
                      ? "border-[#242426] bg-[#18181b] hover:border-[#343438] hover:bg-[#1d1d21]"
                      : "cursor-not-allowed border-[#1e1e21] bg-[#121214] opacity-55"
                }`}
              >
                <div className="flex items-center gap-2">
                  {ex.id === "docs" ? (
                    <BookOpen className="size-3.5 shrink-0 text-vexrs-link" />
                  ) : (
                    <Server className="size-3.5 shrink-0 text-vexrs-shield" />
                  )}
                  <span className="text-[12.5px] font-medium text-[#f0f0f0]">{ex.name}</span>
                  <span
                    className={`ml-auto rounded-[5px] px-1.5 py-0.5 text-[10px] ${
                      isSelected
                        ? "bg-vexrs-shield/20 text-vexrs-link"
                        : ex.available
                          ? "bg-[#222226] text-[#cfcfcf]"
                          : "bg-[#1d1d20] text-[#7a7a7a]"
                    }`}
                  >
                    {isSelected ? "Selecionado" : ex.badge}
                  </span>
                </div>
                <p className="mt-1.5 text-[11.5px] leading-[16px] text-[#a0a0a0]">
                  {ex.description}
                </p>
                <div className="mt-2 flex items-center gap-2 font-mono text-[10px] text-[#7a7a7a]">
                  <span className="truncate">{ex.serviceName}</span>
                  <span>·</span>
                  <span className="truncate">{ex.protoPath}</span>
                </div>
              </button>
            );
          })}
        </div>

        <div className="mt-3 flex items-center justify-between rounded-[8px] bg-[#101012] px-3 py-2 text-[11px] text-[#8c8c8c]">
          <span className="truncate font-mono">API: {config.apiUrl}</span>
          <span className="flex items-center gap-1.5 shrink-0">
            <span
              className={`size-1.5 rounded-full ${
                serverReachable === true
                  ? "bg-emerald-400"
                  : serverReachable === false
                    ? "bg-vexrs-alert"
                    : "bg-[#666]"
              }`}
            />
            {serverReachable === true
              ? "notes-server online"
              : serverReachable === false
                ? "offline"
                : "aguardando RPC"}
          </span>
        </div>
      </div>
    </div>
  );
}

export function SettingsModal() {
  const { config, updateConfig, setAuthPreset, isSettingsOpen, setSettingsOpen } = usePlayground();

  if (!isSettingsOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-[1px]"
      onClick={() => setSettingsOpen(false)}
      role="dialog"
      aria-modal="true"
      aria-label="Ajustes do Playground"
    >
      <div
        className="w-full max-w-[460px] rounded-[12px] border border-[#2a2a2a] bg-[#141416] p-4 text-[#ededed] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-[#242426] pb-3">
          <div className="flex items-center gap-2">
            <SlidersHorizontal className="size-4 text-[#cfcfcf]" strokeWidth={1.7} />
            <div>
              <h2 className="text-[13px] font-medium text-[#f2f2f2]">Ajustes do Ambiente Vexrs</h2>
              <p className="text-[11px] text-[#8c8c8c]">
                Endpoint gRPC-Web, contexto padrão e credencial ativa
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setSettingsOpen(false)}
            aria-label="Fechar ajustes"
            className="grid size-7 place-items-center rounded-[6px] text-[#8c8c8c] hover:bg-[#1f1f22] hover:text-white"
          >
            <X className="size-3.5" />
          </button>
        </div>

        <div className="mt-3 space-y-3 text-[12px]">
          <label className="block">
            <span className="mb-1 block text-[11px] text-[#9a9a9a]">URL do servidor (gRPC-Web)</span>
            <input
              value={config.apiUrl}
              onChange={(e) => updateConfig({ apiUrl: e.target.value })}
              className="h-8 w-full rounded-[7px] border border-[#2a2a2d] bg-[#0f0f11] px-2.5 font-mono text-[11.5px] text-[#ededed] outline-hidden focus:border-vexrs-shield"
            />
          </label>

          <div className="grid grid-cols-2 gap-2.5">
            <label className="block">
              <span className="mb-1 block text-[11px] text-[#9a9a9a]">Organization (org)</span>
              <input
                value={config.org}
                onChange={(e) => updateConfig({ org: e.target.value })}
                className="h-8 w-full rounded-[7px] border border-[#2a2a2d] bg-[#0f0f11] px-2.5 font-mono text-[11.5px] text-[#ededed] outline-hidden focus:border-vexrs-shield"
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-[11px] text-[#9a9a9a]">Tenant</span>
              <input
                value={config.tenant}
                onChange={(e) => updateConfig({ tenant: e.target.value })}
                className="h-8 w-full rounded-[7px] border border-[#2a2a2d] bg-[#0f0f11] px-2.5 font-mono text-[11.5px] text-[#ededed] outline-hidden focus:border-vexrs-shield"
              />
            </label>
          </div>

          <div>
            <span className="mb-1 block text-[11px] text-[#9a9a9a]">Modo de credencial</span>
            <div className="grid grid-cols-3 gap-1.5">
              {(["bearer", "apikey", "anonymous"] as AuthMode[]).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => setAuthPreset(mode)}
                  className={`flex h-8 items-center justify-center gap-1.5 rounded-[7px] border text-[11.5px] transition-colors ${
                    config.authMode === mode
                      ? "border-vexrs-shield bg-vexrs-shield/15 text-[#f2f2f2]"
                      : "border-[#2a2a2d] bg-[#18181b] text-[#a8a8a8] hover:bg-[#202024]"
                  }`}
                >
                  {config.authMode === mode && <Check className="size-3 text-vexrs-shield" />}
                  {mode === "bearer" ? "Bearer" : mode === "apikey" ? "API Key" : "Anônimo"}
                </button>
              ))}
            </div>
          </div>

          {config.authMode === "bearer" && (
            <label className="block">
              <span className="mb-1 block text-[11px] text-[#9a9a9a]">
                Bearer token (demo:&lt;user&gt;:&lt;role&gt;)
              </span>
              <input
                value={config.bearerToken}
                onChange={(e) => updateConfig({ bearerToken: e.target.value })}
                className="h-8 w-full rounded-[7px] border border-[#2a2a2d] bg-[#0f0f11] px-2.5 font-mono text-[11.5px] text-[#ededed] outline-hidden focus:border-vexrs-shield"
              />
            </label>
          )}

          {config.authMode === "apikey" && (
            <label className="block">
              <span className="mb-1 block text-[11px] text-[#9a9a9a]">
                Header x-api-key (key_&lt;id&gt;)
              </span>
              <input
                value={config.apiKey}
                onChange={(e) => updateConfig({ apiKey: e.target.value })}
                className="h-8 w-full rounded-[7px] border border-[#2a2a2d] bg-[#0f0f11] px-2.5 font-mono text-[11.5px] text-[#ededed] outline-hidden focus:border-vexrs-shield"
              />
            </label>
          )}
        </div>

        <div className="mt-4 flex items-center justify-between border-t border-[#242426] pt-3">
          <button
            type="button"
            onClick={() =>
              updateConfig({
                apiUrl: "http://127.0.0.1:8080",
                org: "acme",
                tenant: "prod",
                authMode: "bearer",
                bearerToken: "demo:ana:member",
                apiKey: "key_demo01",
              })
            }
            className="text-[11.5px] text-[#8c8c8c] hover:text-[#e5e5e5]"
          >
            Restaurar padrão
          </button>
          <button
            type="button"
            onClick={() => setSettingsOpen(false)}
            className="rounded-[7px] bg-[#26262a] px-3 py-1.5 text-[12px] font-medium text-[#f2f2f2] hover:bg-[#323237]"
          >
            Concluir
          </button>
        </div>
      </div>
    </div>
  );
}
