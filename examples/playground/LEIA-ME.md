# Vexrs Playground

Interface global dos exemplos do Vexrs, construída com Vite, React, TanStack Router, Tailwind CSS v4, `@vexrs/client` e `@vexrs/react`.

## Como executar localmente

1. Em um terminal na raiz do repositório `Vexrs`, suba o servidor Rust de exemplo:
   ```bash
   cargo run -p notes-server
   ```
2. Em outro terminal, inicie o Playground em modo desenvolvimento:
   ```bash
   pnpm --dir examples/playground dev
   ```
   Acesse `http://localhost:5173`.

## Scripts

- `pnpm --dir examples/playground gen`: regenera os stubs TypeScript via `buf generate` em `src/gen/`.
- `pnpm --dir examples/playground typecheck`: valida os tipos TypeScript (`tsc --noEmit`).
- `pnpm --dir examples/playground build`: gera o bundle de produção com Vite.
- `node examples/playground/e2e/playground.mjs`: executa a verificação E2E em navegador real contra o `notes-server`.

## Arquitetura plugável

- `src/examples/types.ts`: interface padrão (`PlaygroundExampleDefinition`) que qualquer exemplo implementa (cenários do roteiro, widgets dos cards, comandos do terminal e regras automáticas de verificação).
- `src/examples/notesExample.tsx` + `src/components/playground/NotesWorkspace.tsx`: implementação real do exemplo `NotesService` (`ListNotes`, `CreateNote`, `DeleteNote`, isolamento multi-tenant, RBAC, matriz de erros e comando `policy`).
- `src/examples/registry.ts`: catálogo de exemplos exibido no pop-up seletor do topo direito.
- `src/lib/vexrs.ts`: transporte gRPC-Web (`createVexrsTransport`), interceptors de contexto/idempotência/retry/erro e telemetria estruturada.
- `src/components/playground/PlaygroundContext.tsx`: estado compartilhado das sessões de terminal, alertas reais ("Precisa de você") e progresso automático do roteiro.
- `src/components/playground/PlaygroundApp.tsx`: shell padrão de 3 colunas (sidebar de sessões, roteiro vivo e cards interativos).
- `src/components/playground/Terminal.tsx`: terminal agnóstico ao exemplo com comandos globais (`help`, `status`, `org`, `tenant`, `token`, `apikey`, `anon`, `clear`), comandos do exemplo ativo, histórico (`↑`/`↓`) e atalhos clicáveis.
- `src/components/playground/Overlays.tsx`: pop-up seletor de exemplos e modal de ajustes do ambiente.
