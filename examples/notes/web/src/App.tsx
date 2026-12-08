import { Code } from "@connectrpc/connect";
import { QueryClient } from "@tanstack/react-query";
import {
  contextInterceptor,
  createVexrsTransport,
  errorInterceptor,
  idempotencyInterceptor,
  isVexrsError,
  retryInterceptor,
} from "@vexrs/client";
import { VexrsProvider, useMutation, useQuery } from "@vexrs/react";
import { useMemo, useRef, useState } from "react";
import { createNote, deleteNote, listNotes } from "./gen/app/api/notes/v1/notes-NotesService_connectquery";

declare global {
  interface Window {
    __VEXRS_API_URL__?: string;
  }
}

function getApiBaseUrl(): string {
  return window.__VEXRS_API_URL__ ?? import.meta.env.VITE_API_URL ?? "http://127.0.0.1:8080";
}

function NotesPanel({
  org,
  tenant,
  token,
  lastError,
  onClearError,
}: {
  org: string;
  tenant: string;
  token: string;
  lastError: string | null;
  onClearError: () => void;
}) {
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [actionStatus, setActionStatus] = useState<string>("");

  const notesQuery = useQuery(listNotes, { pageSize: 20, pageToken: "" });

  const createMut = useMutation(createNote, {
    onSuccess: () => {
      setTitle("");
      setBody("");
      setActionStatus("created");
      onClearError();
      void notesQuery.refetch();
    },
    onError: (err) => {
      setActionStatus(`create-error:${isVexrsError(err) ? err.code : "unknown"}:${err.message}`);
    },
  });

  const deleteMut = useMutation(deleteNote, {
    onSuccess: () => {
      setActionStatus("deleted");
      onClearError();
      void notesQuery.refetch();
    },
    onError: (err) => {
      setActionStatus(`delete-error:${isVexrsError(err) ? err.code : "unknown"}:${err.message}`);
    },
  });

  return (
    <main style={{ fontFamily: "system-ui, sans-serif", maxWidth: 720, margin: "2rem auto" }}>
      <h1>Vexrs Notes</h1>
      <p data-testid="active-context">
        Context: {org}/{tenant} | Token: {token || "(anonymous)"}
      </p>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          onClearError();
          createMut.mutate({ data: { title, body } });
        }}
        style={{ display: "flex", gap: 8, marginBottom: 16 }}
      >
        <input
          data-testid="note-title"
          placeholder="Title"
          value={title}
          onChange={(e) => setTitle(e.target.value)}
        />
        <input
          data-testid="note-body"
          placeholder="Body"
          value={body}
          onChange={(e) => setBody(e.target.value)}
        />
        <button data-testid="create-note-btn" type="submit">
          Create Note
        </button>
      </form>

      {lastError && (
        <div data-testid="last-error" role="alert" style={{ color: "crimson", marginBottom: 12 }}>
          {lastError}
        </div>
      )}
      {actionStatus && (
        <div data-testid="action-status" style={{ marginBottom: 12 }}>
          {actionStatus}
        </div>
      )}
      {notesQuery.isError && (
        <div data-testid="query-error" style={{ color: "crimson", marginBottom: 12 }}>
          query-error:{isVexrsError(notesQuery.error) ? notesQuery.error.code : "unknown"}:
          {notesQuery.error.message}
        </div>
      )}

      <ul data-testid="notes-list">
        {(notesQuery.data?.notes ?? []).map((note) => (
          <li key={note.id} data-testid={`note-item-${note.id}`}>
            <strong>{note.title}</strong>: {note.body}{" "}
            <button
              data-testid={`delete-note-${note.id}`}
              type="button"
              onClick={() => {
                onClearError();
                deleteMut.mutate({ noteId: note.id });
              }}
            >
              Delete
            </button>
          </li>
        ))}
      </ul>
    </main>
  );
}

export function App() {
  const [org, setOrg] = useState("acme");
  const [tenant, setTenant] = useState("prod");
  const [token, setToken] = useState("demo:ana:member");
  const [lastError, setLastError] = useState<string | null>(null);

  const authRef = useRef({ org, tenant, token });
  authRef.current = { org, tenant, token };

  const queryClient = useMemo(() => new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  }), []);

  const transport = useMemo(
    () =>
      createVexrsTransport({
        baseUrl: getApiBaseUrl(),
        interceptors: [
          contextInterceptor({
            getToken: () => (authRef.current.token ? authRef.current.token : undefined),
            getContext: () => ({
              org: authRef.current.org,
              tenant: authRef.current.tenant,
            }),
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
          errorInterceptor({
            onUnauthenticated: () => setLastError(`code=${Code.Unauthenticated}:unauthenticated`),
            onError: (err) => setLastError(`code=${err.code}:${err.message}`),
          }),
        ],
      }),
    [],
  );

  return (
    <VexrsProvider transport={transport} queryClient={queryClient}>
      <div style={{ maxWidth: 720, margin: "1rem auto", fontFamily: "system-ui, sans-serif" }}>
        <label>
          Org:{" "}
          <select
            data-testid="select-org"
            value={org}
            onChange={(e) => {
              const nextOrg = e.target.value;
              authRef.current.org = nextOrg;
              setOrg(nextOrg);
              setLastError(null);
              void queryClient.invalidateQueries();
            }}
          >
            <option value="acme">acme</option>
            <option value="globex">globex</option>
          </select>
        </label>{" "}
        <label>
          Role:{" "}
          <select
            data-testid="select-token"
            value={token}
            onChange={(e) => {
              const nextToken = e.target.value;
              authRef.current.token = nextToken;
              setToken(nextToken);
              setLastError(null);
              void queryClient.invalidateQueries();
            }}
          >
            <option value="demo:ana:member">Member (demo:ana:member)</option>
            <option value="demo:ana:admin">Author Admin (demo:ana:admin)</option>
            <option value="demo:bruno:admin">Admin (demo:bruno:admin)</option>
            <option value="">Anonymous</option>
          </select>
        </label>
      </div>
      <NotesPanel
        org={org}
        tenant={tenant}
        token={token}
        lastError={lastError}
        onClearError={() => setLastError(null)}
      />
    </VexrsProvider>
  );
}
