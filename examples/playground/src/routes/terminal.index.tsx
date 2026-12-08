import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useEffect } from "react";
import { usePlayground } from "@/components/playground/PlaygroundContext";

export const Route = createFileRoute("/terminal/")({
  head: () => ({
    meta: [
      { title: "Terminal · Vexrs Playground" },
      {
        name: "description",
        content: "Terminal interativo do Vexrs Playground para execução e logs RPC.",
      },
    ],
  }),
  component: TerminalIndexPage,
});

function TerminalIndexPage() {
  const { activeSessionId, createNewSession } = usePlayground();
  const navigate = useNavigate();

  useEffect(() => {
    const target = activeSessionId ?? createNewSession();
    void navigate({ to: "/terminal/$taskId", params: { taskId: target }, replace: true });
  }, [activeSessionId, createNewSession, navigate]);

  return null;
}
