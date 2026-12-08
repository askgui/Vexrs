import { createFileRoute } from "@tanstack/react-router";
import { usePlayground } from "@/components/playground/PlaygroundContext";
import { Terminal } from "@/components/playground/Terminal";

export const Route = createFileRoute("/terminal/$taskId")({
  head: () => ({
    meta: [
      { title: "Terminal · Vexrs Playground" },
      {
        name: "description",
        content: "Sessão de terminal e logs RPC em tempo real no Vexrs Playground.",
      },
    ],
  }),
  component: TerminalPage,
});

function TerminalPage() {
  const { taskId } = Route.useParams();
  const { activeExample, sessions } = usePlayground();
  const scenario = activeExample.scenarios.find((s) => s.id === taskId);
  const hasSession = Boolean(sessions[taskId]);
  return (
    <Terminal
      key={taskId}
      sessionId={taskId}
      scenario={scenario}
      missing={!scenario && !hasSession}
    />
  );
}
