import { createFileRoute } from "@tanstack/react-router";
import { PlaygroundHome } from "@/components/playground/PlaygroundApp";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Vexrs · Playground" },
      {
        name: "description",
        content:
          "Vexrs Playground: laboratório interativo de políticas Protobuf, gRPC-Web e isolamento por tenant.",
      },
      { property: "og:title", content: "Vexrs · Playground" },
      {
        property: "og:description",
        content:
          "Vexrs Playground: laboratório interativo de políticas Protobuf, gRPC-Web e isolamento por tenant.",
      },
      { property: "og:type", content: "website" },
    ],
  }),
  component: Index,
});

function Index() {
  return <PlaygroundHome />;
}
