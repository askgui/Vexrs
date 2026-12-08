import { ConnectError } from "@connectrpc/connect";
import { isVexrsError } from "@vexrs/client";
import { useMutation, useQuery } from "@vexrs/react";
import { RefreshCw, ShieldAlert, Trash2 } from "lucide-react";
import { useState } from "react";
import {
  createNote,
  deleteNote,
  listNotes,
} from "@/gen/app/api/notes/v1/notes-NotesService_connectquery";
import { describeGrpcCode, summarizeCredential } from "@/lib/vexrs";
import { usePlayground } from "./PlaygroundContext";

export const NOTES_PROTO_POLICIES = [
  {
    method: "ListNotes",
    auth: "REQUIRED",
    minRole: "MEMBER",
    apiKey: "ALLOWED",
    flags: "read_only: true",
  },
  {
    method: "CreateNote",
    auth: "REQUIRED",
    minRole: "MEMBER",
    apiKey: "ALLOWED",
    flags: "idempotent: true",
  },
  {
    method: "DeleteNote",
    auth: "REQUIRED",
    minRole: "ADMIN_ROLE",
    apiKey: "DENIED",
    flags: "only_author_can_delete",
  },
] as const;

export const NOTES_PROTO_SOURCE = `service NotesService {
  option (vexrs.policy.v1.service) = {
    surface: API
    default_scope: TENANT
  };

  rpc ListNotes(ListNotesRequest) returns (ListNotesResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED
      min_role: MEMBER
      api_key: ALLOWED
      read_only: true
    };
  }

  rpc CreateNote(CreateNoteRequest) returns (CreateNoteResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED
      min_role: MEMBER
      api_key: ALLOWED
      idempotent: true
    };
  }

  rpc DeleteNote(DeleteNoteRequest) returns (DeleteNoteResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED
      min_role: ADMIN_ROLE
      api_key: DENIED
    };
  }
}`;

export function ContextSummaryStrip({
  onSelectScenario,
}: {
  onSelectScenario?: () => void;
}) {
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
        {onSelectScenario && (
          <button
            type="button"
            onClick={onSelectScenario}
            className="ml-auto text-[11px] text-vexrs-link hover:underline"
          >
            Alterar ambiente
          </button>
        )}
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

export function AuthModesWidget({ taskId }: { taskId: string }) {
  const { config, setAuthPreset, activateScenarioSession, queryClient } = usePlayground();
  const [probeResult, setProbeResult] = useState<string>("");
  const notesQuery = useQuery(listNotes, { pageSize: 20, pageToken: "" });

  const deleteMut = useMutation(deleteNote, {
    onSuccess: () => {
      setProbeResult("DeleteNote -> OK");
      void notesQuery.refetch();
    },
    onError: (err) => {
      const ce = ConnectError.from(err);
      setProbeResult(`DeleteNote -> ${describeGrpcCode(ce.code)}: ${ce.rawMessage || ce.message}`);
    },
  });

  const activatePreset = (mode: "bearer" | "apikey" | "anonymous", value?: string) => {
    activateScenarioSession(taskId);
    setAuthPreset(mode, value);
    setProbeResult("");
    void queryClient.invalidateQueries();
  };

  return (
    <div className="mt-3 px-3">
      <div className="flex flex-wrap gap-1.5">
        <button
          type="button"
          onClick={() => activatePreset("bearer", "demo:ana:member")}
          className={`rounded-[6px] border px-2 py-1 text-[11px] transition-colors ${
            config.authMode === "bearer" && config.bearerToken === "demo:ana:member"
              ? "border-vexrs-shield bg-vexrs-shield/15 text-white"
              : "border-[#2a2a2d] bg-[#161618] text-[#cfcfcf] hover:bg-[#202024]"
          }`}
        >
          Bearer: demo:ana:member
        </button>
        <button
          type="button"
          onClick={() => activatePreset("bearer", "demo:ana:admin")}
          className={`rounded-[6px] border px-2 py-1 text-[11px] transition-colors ${
            config.authMode === "bearer" && config.bearerToken === "demo:ana:admin"
              ? "border-vexrs-shield bg-vexrs-shield/15 text-white"
              : "border-[#2a2a2d] bg-[#161618] text-[#cfcfcf] hover:bg-[#202024]"
          }`}
        >
          Bearer: demo:ana:admin
        </button>
        <button
          type="button"
          onClick={() => activatePreset("apikey", "key_demo01")}
          className={`rounded-[6px] border px-2 py-1 text-[11px] transition-colors ${
            config.authMode === "apikey"
              ? "border-vexrs-warning bg-vexrs-warning/15 text-white"
              : "border-[#2a2a2d] bg-[#161618] text-[#cfcfcf] hover:bg-[#202024]"
          }`}
        >
          API Key: key_demo01
        </button>
        <button
          type="button"
          onClick={() => activatePreset("anonymous")}
          className={`rounded-[6px] border px-2 py-1 text-[11px] transition-colors ${
            config.authMode === "anonymous"
              ? "border-vexrs-alert bg-vexrs-alert/15 text-white"
              : "border-[#2a2a2d] bg-[#161618] text-[#cfcfcf] hover:bg-[#202024]"
          }`}
        >
          Anonymous
        </button>
      </div>

      <div className="mt-2.5 flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={async () => {
            activateScenarioSession(taskId);
            const res = await notesQuery.refetch();
            if (res.isError) {
              const ce = ConnectError.from(res.error);
              setProbeResult(`ListNotes -> ${describeGrpcCode(ce.code)}: ${ce.rawMessage || ce.message}`);
            } else {
              setProbeResult(`ListNotes -> OK (${res.data?.notes.length ?? 0} nota(s))`);
            }
          }}
          className="rounded-[5px] border border-[#2d2d32] bg-[#19191d] px-2 py-1 text-[11px] text-[#e5e5e5] hover:bg-[#242429]"
        >
          Testar ListNotes
        </button>
        <button
          type="button"
          onClick={() => {
            activateScenarioSession(taskId);
            const firstId = notesQuery.data?.notes[0]?.id ?? "note_1";
            deleteMut.mutate({ noteId: firstId });
          }}
          className="rounded-[5px] border border-[#2d2d32] bg-[#19191d] px-2 py-1 text-[11px] text-[#e5e5e5] hover:bg-[#242429]"
        >
          Testar DeleteNote
        </button>
        {probeResult && (
          <span
            className={`font-mono text-[11px] ${
              probeResult.includes("-> OK") ? "text-emerald-300" : "text-[#f2b8ad]"
            }`}
          >
            {probeResult}
          </span>
        )}
      </div>
    </div>
  );
}

export function ProtoPolicyWidget() {
  const [showProto, setShowProto] = useState(false);
  return (
    <div className="mt-3 px-3">
      <div className="overflow-hidden rounded-[7px] border border-[#242427] bg-[#131315]">
        <table className="w-full text-left font-mono text-[10.5px]">
          <thead className="border-b border-[#242427] bg-[#19191c] text-[#9a9a9a]">
            <tr>
              <th className="px-2.5 py-1.5 font-medium">RPC</th>
              <th className="px-2.5 py-1.5 font-medium">min_role</th>
              <th className="px-2.5 py-1.5 font-medium">api_key</th>
              <th className="px-2.5 py-1.5 font-medium">Regra</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#202024] text-[#d5d5d5]">
            {NOTES_PROTO_POLICIES.map((row) => (
              <tr key={row.method}>
                <td className="px-2.5 py-1.5 text-vexrs-link">{row.method}</td>
                <td className="px-2.5 py-1.5">{row.minRole}</td>
                <td
                  className={`px-2.5 py-1.5 ${
                    row.apiKey === "DENIED" ? "text-vexrs-alert" : "text-emerald-400"
                  }`}
                >
                  {row.apiKey}
                </td>
                <td className="px-2.5 py-1.5 text-[#9a9a9a]">{row.flags}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <button
        type="button"
        onClick={() => setShowProto((v) => !v)}
        className="mt-2 text-[11px] text-vexrs-link hover:underline"
      >
        {showProto ? "Ocultar contrato .proto" : "Inspecionar contrato .proto"}
      </button>
      {showProto && (
        <pre className="mt-2 overflow-x-auto rounded-[7px] border border-[#242427] bg-[#101012] p-3 font-mono text-[10.5px] leading-[17px] text-[#d0d0d0]">
          {NOTES_PROTO_SOURCE}
        </pre>
      )}
    </div>
  );
}

export function TenantIsolationWidget({ taskId }: { taskId: string }) {
  const { config, updateConfig, activateScenarioSession } = usePlayground();
  const notesQuery = useQuery(listNotes, { pageSize: 20, pageToken: "" });

  const switchScope = (org: string, tenant: string) => {
    activateScenarioSession(taskId);
    updateConfig({ org, tenant });
  };

  const titles = (notesQuery.data?.notes ?? []).map((n) => n.title);

  return (
    <div className="mt-3 px-3">
      <div className="flex flex-wrap items-center gap-1.5">
        {[
          { org: "acme", tenant: "prod" },
          { org: "globex", tenant: "prod" },
          { org: "acme", tenant: "staging" },
        ].map((item) => {
          const active = config.org === item.org && config.tenant === item.tenant;
          return (
            <button
              key={`${item.org}/${item.tenant}`}
              type="button"
              onClick={() => switchScope(item.org, item.tenant)}
              className={`rounded-[6px] border px-2 py-1 font-mono text-[11px] transition-colors ${
                active
                  ? "border-vexrs-shield bg-vexrs-shield/15 text-white"
                  : "border-[#2a2a2d] bg-[#161618] text-[#cfcfcf] hover:bg-[#202024]"
              }`}
            >
              {item.org}/{item.tenant}
            </button>
          );
        })}
        <span className="ml-auto font-mono text-[11px] text-[#9a9a9a]">
          {notesQuery.isFetching
            ? "consultando..."
            : notesQuery.isError
              ? "bloqueado"
              : `${titles.length} nota(s) no escopo`}
        </span>
      </div>
      {!notesQuery.isError && (
        <div className="mt-2 rounded-[6px] border border-[#222226] bg-[#121214] px-2.5 py-1.5 font-mono text-[11px] text-[#a8a8a8]">
          {titles.length === 0
            ? `Escopo ${config.org}/${config.tenant} isolado (0 notas visíveis).`
            : `Visíveis em ${config.org}/${config.tenant}: ${titles.join(", ")}`}
        </div>
      )}
    </div>
  );
}

export function NotesCrudWidget({ taskId }: { taskId: string }) {
  const { config, activateScenarioSession, clearLastError } = usePlayground();
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [statusMsg, setStatusMsg] = useState<string>("");

  const notesQuery = useQuery(listNotes, { pageSize: 20, pageToken: "" });

  const createMut = useMutation(createNote, {
    onSuccess: (res) => {
      setTitle("");
      setBody("");
      setStatusMsg(`created:${res.note?.id ?? "ok"}`);
      clearLastError();
      void notesQuery.refetch();
    },
    onError: (err) => {
      setStatusMsg(`create-error:${isVexrsError(err) ? err.code : "unknown"}:${err.message}`);
    },
  });

  const deleteMut = useMutation(deleteNote, {
    onSuccess: () => {
      setStatusMsg("deleted");
      clearLastError();
      void notesQuery.refetch();
    },
    onError: (err) => {
      setStatusMsg(`delete-error:${isVexrsError(err) ? err.code : "unknown"}:${err.message}`);
    },
  });

  return (
    <div className="mt-3 px-3">
      <div className="rounded-[8px] border border-[#252529] bg-[#121214] p-3">
        <div className="mb-2.5 flex items-center justify-between text-[11px] text-[#9a9a9a]">
          <span className="font-mono">
            {config.org}/{config.tenant} · {summarizeCredential(config)}
          </span>
          <button
            type="button"
            onClick={() => {
              activateScenarioSession(taskId);
              void notesQuery.refetch();
            }}
            className="inline-flex items-center gap-1 rounded-[5px] px-1.5 py-0.5 text-[#bdbdbd] hover:bg-[#1e1e22] hover:text-white"
          >
            <RefreshCw className={`size-3 ${notesQuery.isFetching ? "animate-spin" : ""}`} />
            Atualizar
          </button>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            activateScenarioSession(taskId);
            clearLastError();
            createMut.mutate({ data: { title, body } });
          }}
          className="flex flex-wrap gap-2"
        >
          <input
            data-testid="note-title"
            placeholder="Título da nota"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            className="h-8 min-w-[140px] flex-1 rounded-[6px] border border-[#2a2a2d] bg-[#0b0b0c] px-2.5 text-[12px] text-[#ededed] outline-hidden placeholder:text-[#666] focus:border-vexrs-shield"
          />
          <input
            data-testid="note-body"
            placeholder="Conteúdo"
            value={body}
            onChange={(e) => setBody(e.target.value)}
            className="h-8 min-w-[160px] flex-[1.4] rounded-[6px] border border-[#2a2a2d] bg-[#0b0b0c] px-2.5 text-[12px] text-[#ededed] outline-hidden placeholder:text-[#666] focus:border-vexrs-shield"
          />
          <button
            data-testid="create-note-btn"
            type="submit"
            disabled={createMut.isPending}
            className="h-8 rounded-[6px] bg-vexrs-shield px-3 text-[12px] font-medium text-white transition-opacity hover:opacity-90 disabled:opacity-50"
          >
            {createMut.isPending ? "Criando..." : "Criar Nota"}
          </button>
        </form>

        {statusMsg && (
          <div
            data-testid="action-status"
            className={`mt-2 rounded-[5px] px-2 py-1 font-mono text-[11px] ${
              statusMsg.includes("error")
                ? "bg-vexrs-alert/15 text-[#f2b8ad]"
                : "bg-emerald-500/10 text-emerald-300"
            }`}
          >
            {statusMsg}
          </div>
        )}

        {notesQuery.isError && (
          <div
            data-testid="query-error"
            className="mt-2 rounded-[5px] bg-vexrs-alert/15 px-2 py-1 font-mono text-[11px] text-[#f2b8ad]"
          >
            query-error:{isVexrsError(notesQuery.error) ? notesQuery.error.code : "unknown"}:
            {notesQuery.error.message}
          </div>
        )}

        <ul data-testid="notes-list" className="mt-3 space-y-1.5">
          {(notesQuery.data?.notes ?? []).length === 0 && !notesQuery.isError && (
            <li className="rounded-[6px] border border-dashed border-[#242428] px-2.5 py-2 text-[11.5px] text-[#7a7a7a]">
              Nenhuma nota neste tenant ({config.org}/{config.tenant}).
            </li>
          )}
          {(notesQuery.data?.notes ?? []).map((note) => (
            <li
              key={note.id}
              data-testid={`note-item-${note.id}`}
              className="flex items-center gap-2 rounded-[6px] border border-[#232327] bg-[#17171a] px-2.5 py-1.5 text-[12px]"
            >
              <span className="font-mono text-[10.5px] text-[#8a8a8a]">{note.id}</span>
              <span className="font-medium text-[#f0f0f0]">{note.title}</span>
              <span className="truncate text-[#a8a8a8]">{note.body}</span>
              <button
                data-testid={`delete-note-${note.id}`}
                type="button"
                disabled={deleteMut.isPending}
                onClick={() => {
                  activateScenarioSession(taskId);
                  clearLastError();
                  deleteMut.mutate({ noteId: note.id });
                }}
                className="ml-auto inline-flex items-center gap-1 rounded-[5px] border border-[#2d2d32] px-2 py-0.5 text-[11px] text-[#cfcfcf] hover:border-vexrs-alert/60 hover:bg-vexrs-alert/15 hover:text-white"
              >
                <Trash2 className="size-3" />
                Deletar
              </button>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

export function AuthorRbacWidget({ taskId }: { taskId: string }) {
  const { config, setAuthPreset, activateScenarioSession } = usePlayground();
  const [rbacFeedback, setRbacFeedback] = useState<string>("");
  const notesQuery = useQuery(listNotes, { pageSize: 20, pageToken: "" });

  const deleteMut = useMutation(deleteNote, {
    onSuccess: () => {
      setRbacFeedback("DeleteNote -> OK (autor + admin confirmados)");
      void notesQuery.refetch();
    },
    onError: (err) => {
      const ce = ConnectError.from(err);
      setRbacFeedback(`DeleteNote -> ${describeGrpcCode(ce.code)}: ${ce.rawMessage || ce.message}`);
    },
  });

  const pickIdentity = (token: string) => {
    activateScenarioSession(taskId);
    setAuthPreset("bearer", token);
    setRbacFeedback("");
  };

  const firstNote = notesQuery.data?.notes[0];

  return (
    <div className="mt-3 px-3">
      <div className="flex flex-wrap gap-1.5">
        {[
          { token: "demo:ana:member", label: "Ana (member)" },
          { token: "demo:bruno:admin", label: "Bruno (admin, não-autor)" },
          { token: "demo:ana:admin", label: "Ana (author admin)" },
        ].map((item) => {
          const active = config.authMode === "bearer" && config.bearerToken === item.token;
          return (
            <button
              key={item.token}
              type="button"
              onClick={() => pickIdentity(item.token)}
              className={`rounded-[6px] border px-2 py-1 text-[11px] transition-colors ${
                active
                  ? "border-vexrs-shield bg-vexrs-shield/15 text-white"
                  : "border-[#2a2a2d] bg-[#161618] text-[#cfcfcf] hover:bg-[#202024]"
              }`}
            >
              {item.label}
            </button>
          );
        })}
      </div>
      <div className="mt-2.5 flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={() => {
            activateScenarioSession(taskId);
            if (!firstNote) {
              setRbacFeedback("Crie uma nota no card acima primeiro para testar DeleteNote.");
              return;
            }
            deleteMut.mutate({ noteId: firstNote.id });
          }}
          className="rounded-[5px] border border-[#2d2d32] bg-[#19191d] px-2 py-1 text-[11px] text-[#e5e5e5] hover:bg-[#242429]"
        >
          {firstNote ? `Testar Delete (${firstNote.id})` : "Testar Delete (sem notas)"}
        </button>
        {rbacFeedback && (
          <span
            className={`font-mono text-[11px] ${
              rbacFeedback.includes("-> OK") ? "text-emerald-300" : "text-[#f2b8ad]"
            }`}
          >
            {rbacFeedback}
          </span>
        )}
      </div>
    </div>
  );
}

export function ErrorMatrixWidget({ taskId }: { taskId: string }) {
  const { updateConfig, setAuthPreset, activateScenarioSession, config } = usePlayground();
  const [matrixResult, setMatrixResult] = useState<string>("");

  const createMut = useMutation(createNote, {
    onError: (err) => {
      const ce = ConnectError.from(err);
      setMatrixResult(`${describeGrpcCode(ce.code)}: ${ce.rawMessage || ce.message}`);
    },
  });

  const deleteMut = useMutation(deleteNote, {
    onError: (err) => {
      const ce = ConnectError.from(err);
      setMatrixResult(`${describeGrpcCode(ce.code)}: ${ce.rawMessage || ce.message}`);
    },
  });

  return (
    <div className="mt-3 px-3">
      <div className="flex flex-wrap gap-1.5">
        <button
          type="button"
          onClick={() => {
            activateScenarioSession(taskId);
            setMatrixResult("");
            updateConfig({ org: "forbidden" });
          }}
          className={`rounded-[6px] border px-2 py-1 font-mono text-[11px] ${
            config.org === "forbidden"
              ? "border-vexrs-alert bg-vexrs-alert/15 text-white"
              : "border-[#2a2a2d] bg-[#161618] text-[#cfcfcf] hover:bg-[#202024]"
          }`}
        >
          org = &quot;forbidden&quot;
        </button>
        <button
          type="button"
          onClick={() => {
            activateScenarioSession(taskId);
            createMut.mutate({ data: { title: "   ", body: "vazio" } });
          }}
          className="rounded-[6px] border border-[#2a2a2d] bg-[#161618] px-2 py-1 font-mono text-[11px] text-[#cfcfcf] hover:bg-[#202024]"
        >
          Título vazio (InvalidArgument)
        </button>
        <button
          type="button"
          onClick={() => {
            activateScenarioSession(taskId);
            deleteMut.mutate({ noteId: "note_999999" });
          }}
          className="rounded-[6px] border border-[#2a2a2d] bg-[#161618] px-2 py-1 font-mono text-[11px] text-[#cfcfcf] hover:bg-[#202024]"
        >
          ID inexistente (NotFound)
        </button>
        <button
          type="button"
          onClick={() => {
            activateScenarioSession(taskId);
            setMatrixResult("");
            updateConfig({ org: "acme", tenant: "prod" });
            setAuthPreset("bearer", "demo:ana:member");
          }}
          className="rounded-[6px] border border-[#2a2a2d] bg-[#161618] px-2 py-1 font-mono text-[11px] text-[#cfcfcf] hover:bg-[#202024]"
        >
          Restaurar acme/prod
        </button>
      </div>
      {matrixResult && (
        <div className="mt-2 rounded-[5px] bg-vexrs-alert/15 px-2 py-1 font-mono text-[11px] text-[#f2b8ad]">
          {matrixResult}
        </div>
      )}
    </div>
  );
}

export function DocsReferenceView({ onBackToNotes }: { onBackToNotes: () => void }) {
  return (
    <main className="relative flex min-w-0 flex-1 overflow-y-auto px-7 py-12">
      <div className="mx-auto w-full max-w-[820px]">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-[24px] font-normal tracking-[-0.02em] text-[#f2f2f2]">
              Contrato &amp; Invariantes <span className="text-[#8c8c8c]">NotesService</span>
            </h1>
            <p className="mt-1.5 text-[13px] text-[#a8a8a8]">
              Referência rápida das políticas declaradas em{" "}
              <code className="font-mono text-[#d0d0d0]">
                examples/notes/proto/app/api/notes/v1/notes.proto
              </code>
            </p>
          </div>
          <button
            type="button"
            onClick={onBackToNotes}
            className="rounded-[7px] border border-[#2c2c30] bg-[#18181b] px-3 py-1.5 text-[12px] text-[#ededed] hover:bg-[#222226]"
          >
            Voltar ao Notes
          </button>
        </div>

        <div className="mt-6">
          <ProtoPolicyWidget />
        </div>

        <div className="mt-5 px-3">
          <pre className="overflow-x-auto rounded-[8px] border border-[#252529] bg-[#121214] p-4 font-mono text-[11.5px] leading-[19px] text-[#d8d8d8]">
            {NOTES_PROTO_SOURCE}
          </pre>
        </div>
      </div>
    </main>
  );
}
