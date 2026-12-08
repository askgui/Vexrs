import { Code, ConnectError, createClient } from "@connectrpc/connect";
import {
  AuthModesWidget,
  DocsReferenceView,
  ErrorMatrixWidget,
  NOTES_PROTO_POLICIES,
  NotesCrudWidget,
  ProtoPolicyWidget,
  AuthorRbacWidget,
  TenantIsolationWidget,
} from "@/components/playground/NotesWorkspace";
import { NotesService } from "@/gen/app/api/notes/v1/notes_pb";
import { describeGrpcCode } from "@/lib/vexrs";
import type { PlaygroundExampleDefinition } from "./types";

export const notesExample: PlaygroundExampleDefinition = {
  id: "notes",
  name: "Notes (Multi-Tenant gRPC-Web)",
  tagline: "Exemplo ativo · notes-server",
  serviceName: "app.api.notes.v1.NotesService",
  protoPath: "examples/notes/proto/app/api/notes/v1/notes.proto",
  available: true,
  badge: "Ativo",
  description:
    "CRUD de notas com política declarada no .proto, isolamento por organização/tenant, Bearer vs API Key, autor vs admin e outbox.",
  scenarios: [
    {
      id: "t1",
      kind: "slack",
      title: "1. Testar credenciais (Bearer, API key e Anônimo)",
      channel: "@",
      who: "vexrs-server",
      author: "Auth",
      summary:
        "Alterne entre Bearer (demo:<user>:<role>), x-api-key (key_<id>) e Anônimo. ListNotes aceita API key; DeleteNote bloqueia API key no gate.",
      actionLabel: "Abrir logs de Auth",
      renderWidget: () => <AuthModesWidget taskId="t1" />,
    },
    {
      id: "t2",
      kind: "slack",
      title: "2. Conferir políticas declaradas em notes.proto",
      channel: "#",
      who: "vexrs-build",
      author: "Build",
      summary:
        "Contrato único com surface=API e default_scope=TENANT: nenhuma requisição aceita tenant_id ou user_id no payload.",
      actionLabel: "Abrir logs de Contrato",
      renderWidget: () => <ProtoPolicyWidget />,
    },
    {
      id: "t3",
      kind: "cal",
      title: "3. Criar e listar notas reais (CreateNote + Outbox)",
      actionLabel: "Abrir terminal CRUD",
      event: {
        name: "NotesService · gRPC-Web em tempo real",
        rocket: true,
        when: "Execução · notes-server · Pipeline Tower",
        tags: ["CORS", "gRPC-Web", "Idempotency", "Outbox", "TenantScope"],
        more: 2,
        note: "Crie, liste e delete notas reais contra o notes-server em Rust. Toda chamada passa por CORS -> GrpcWebLayer -> StripSourceDetails -> VexrsGateLayer.",
      },
      renderWidget: () => <NotesCrudWidget taskId="t3" />,
    },
    {
      id: "t4",
      kind: "slack",
      title: "4. Comprovar isolamento multi-tenant (acme vs globex)",
      channel: "#",
      who: "vexrs-store",
      author: "Scope",
      summary:
        "Depois de criar uma nota em acme/prod, troque para globex/prod ou acme/staging e confirme que nenhuma nota vaza entre escopos.",
      actionLabel: "Abrir logs de Isolamento",
      renderWidget: () => <TenantIsolationWidget taskId="t4" />,
    },
    {
      id: "t5",
      kind: "cal",
      title: "5. Validar RBAC no gate e autoria no domínio",
      actionLabel: "Abrir logs de RBAC",
      event: {
        name: "AuthorizedState · min_role vs NotAuthor",
        when: "Autenticação · ContextResolver · RequestExt",
        tags: ["demo:ana:member", "demo:bruno:admin", "demo:ana:admin", "PermissionDenied"],
        note: "Member leva PermissionDenied (7) no gate ao tentar DeleteNote. Bruno (admin) passa pelo gate, mas só o autor original (Ana admin) consegue apagar.",
      },
      renderWidget: () => <AuthorRbacWidget taskId="t5" />,
    },
    {
      id: "t6",
      kind: "cal",
      title: "6. Explorar matriz de erros públicos",
      actionLabel: "Abrir logs de Erros",
      event: {
        name: "VexrsError · StripSourceDetailsLayer",
        when: "Segurança · códigos públicos · x-vexrs-context",
        tags: ["InvalidArgument (3)", "NotFound (5)", "PermissionDenied (7)", "Unauthenticated (16)"],
        note: "Dispare org='forbidden', título vazio ou ID inexistente e veja códigos públicos sem vazamento de detalhes internos.",
      },
      renderWidget: () => <ErrorMatrixWidget taskId="t6" />,
    },
  ],
  quickCommands: [
    "list",
    "create Nota Teste | via terminal",
    "apikey key_demo01",
    "token demo:ana:admin",
    "org globex",
    "org acme",
    "policy",
  ],
  commands: [
    {
      name: "policy",
      syntax: "policy",
      description: "Exibe as regras declaradas no notes.proto",
      run: async (_args, runtime) => {
        const lines = NOTES_PROTO_POLICIES.map(
          (p) => `  • ${p.method.padEnd(11)} auth=${p.auth} min_role=${p.minRole} api_key=${p.apiKey} (${p.flags})`,
        ).join("\n");
        runtime.log("INFO", "notes::policy", `Políticas de NotesService:\n${lines}`);
      },
    },
    {
      name: "list",
      syntax: "list",
      description: "Executa NotesService.ListNotes no servidor real",
      run: async (_args, runtime) => {
        const client = createClient(NotesService, runtime.transport);
        runtime.setRunning(true);
        try {
          const res = await client.listNotes({ pageSize: 20, pageToken: "" });
          if (res.notes.length === 0) {
            runtime.log(
              "INFO",
              "notes::list",
              `0 notas encontradas em ${runtime.config.org}/${runtime.config.tenant}.`,
            );
          } else {
            const summary = res.notes
              .map((n) => `  • [${n.id}] ${n.title}: ${n.body}`)
              .join("\n");
            runtime.log(
              "INFO",
              "notes::list",
              `${res.notes.length} nota(s) em ${runtime.config.org}/${runtime.config.tenant}:\n${summary}`,
            );
          }
        } catch (err) {
          const ce = ConnectError.from(err);
          runtime.log(
            "ERR",
            "notes::list",
            `Falha ${describeGrpcCode(ce.code)}: ${ce.rawMessage || ce.message}`,
          );
        } finally {
          runtime.setRunning(false);
        }
      },
    },
    {
      name: "create",
      syntax: "create <título> | <corpo>",
      description: "Executa NotesService.CreateNote",
      run: async (args, runtime) => {
        const [titlePart, bodyPart] = args.split("|").map((s) => s.trim());
        const client = createClient(NotesService, runtime.transport);
        runtime.setRunning(true);
        try {
          const res = await client.createNote({
            data: {
              title: titlePart ?? "",
              body: bodyPart ?? "criada via terminal",
            },
          });
          void runtime.queryClient.invalidateQueries();
          runtime.log(
            "INFO",
            "notes::create",
            `Nota criada: [${res.note?.id ?? "?"}] ${res.note?.title ?? ""} — ${res.note?.body ?? ""}`,
          );
        } catch (err) {
          const ce = ConnectError.from(err);
          runtime.log(
            "ERR",
            "notes::create",
            `Falha ${describeGrpcCode(ce.code)}: ${ce.rawMessage || ce.message}`,
          );
        } finally {
          runtime.setRunning(false);
        }
      },
    },
    {
      name: "delete",
      syntax: "delete <note_id>",
      description: "Executa NotesService.DeleteNote",
      run: async (args, runtime) => {
        if (!args.trim()) {
          runtime.log("WARN", "notes::delete", "Informe o id da nota: ex. 'delete note_1'.");
          return;
        }
        const client = createClient(NotesService, runtime.transport);
        runtime.setRunning(true);
        try {
          await client.deleteNote({ noteId: args.trim() });
          void runtime.queryClient.invalidateQueries();
          runtime.log("INFO", "notes::delete", `Nota '${args.trim()}' removida com sucesso.`);
        } catch (err) {
          const ce = ConnectError.from(err);
          runtime.log(
            "ERR",
            "notes::delete",
            `Falha ${describeGrpcCode(ce.code)}: ${ce.rawMessage || ce.message}`,
          );
        } finally {
          runtime.setRunning(false);
        }
      },
    },
  ],
  evaluateCompletion: (event, prev) => {
    const completedIds: string[] = [];
    const testedAuthModes = prev.testedAuthModes.includes(event.authMode)
      ? prev.testedAuthModes
      : [...prev.testedAuthModes, event.authMode];
    let orgsWithNotesSeen = prev.orgsWithNotesSeen;

    const scopeKey = `${event.org}/${event.tenant}`;
    if (event.ok && event.method === "CreateNote") {
      completedIds.push("t3");
      if (!orgsWithNotesSeen.includes(scopeKey)) {
        orgsWithNotesSeen = [...orgsWithNotesSeen, scopeKey];
      }
    }

    if (event.ok && event.method === "ListNotes") {
      const count = Number(event.responseMeta?.notesCount ?? 0);
      if (count > 0 && !orgsWithNotesSeen.includes(scopeKey)) {
        orgsWithNotesSeen = [...orgsWithNotesSeen, scopeKey];
      }
      if (count === 0 && orgsWithNotesSeen.some((seen) => seen !== scopeKey)) {
        completedIds.push("t4");
      }
    }

    if (event.authMode === "apikey" || event.authMode === "anonymous" || testedAuthModes.length >= 2) {
      completedIds.push("t1");
    }

    if (event.method === "DeleteNote") {
      if (event.ok || event.grpcCode === Code.PermissionDenied) {
        completedIds.push("t5");
        completedIds.push("t2");
      }
    }

    if (
      !event.ok &&
      (event.grpcCode === Code.InvalidArgument ||
        event.grpcCode === Code.NotFound ||
        event.grpcCode === Code.Unauthenticated ||
        (event.grpcCode === Code.PermissionDenied && event.org === "forbidden"))
    ) {
      completedIds.push("t6");
    }

    return {
      completedIds,
      tracker: {
        ...prev,
        orgsWithNotesSeen,
        testedAuthModes,
      },
    };
  },
};

export const docsExample: PlaygroundExampleDefinition = {
  id: "docs",
  name: "Contrato & Invariantes (.proto)",
  tagline: "Referência interativa do playground",
  serviceName: "vexrs.policy.v1",
  protoPath: "proto/vexrs/policy/v1/policy.proto",
  available: true,
  badge: "Docs",
  description:
    "Tabela das políticas do NotesService, headers do protocolo (x-vexrs-context, x-api-key, x-vexrs-idempotency-key) e mapeamento de erros.",
  scenarios: [],
  commands: [],
  quickCommands: ["status", "help"],
  renderFullView: (onBack) => <DocsReferenceView onBackToNotes={onBack} />,
};
