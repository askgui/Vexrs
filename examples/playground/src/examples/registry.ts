import { docsExample, notesExample } from "./notesExample";
import type { PlaygroundExampleDefinition } from "./types";

export const PLAYGROUND_EXAMPLES: PlaygroundExampleDefinition[] = [
  notesExample,
  docsExample,
  {
    id: "portal",
    name: "Portal Token (Escopo RESOURCE)",
    tagline: "Em breve no catálogo",
    serviceName: "app.portal.v1",
    protoPath: "—",
    available: false,
    badge: "Em breve",
    description:
      "Fluxo de acesso externo com x-vexrs-token escopado a um único recurso sem conta de organização.",
    scenarios: [],
    commands: [],
    quickCommands: [],
  },
  {
    id: "cedar",
    name: "Autorização Cedar (vexrs-cedar)",
    tagline: "Em breve no catálogo",
    serviceName: "vexrs.cedar.v1",
    protoPath: "—",
    available: false,
    badge: "Em breve",
    description:
      "Avaliação de políticas Cedar plugáveis em conjunto com o gate estático do Vexrs.",
    scenarios: [],
    commands: [],
    quickCommands: [],
  },
];

export type ExampleId = "notes" | "docs";

export function getExampleById(id: string): PlaygroundExampleDefinition {
  return PLAYGROUND_EXAMPLES.find((ex) => ex.id === id) ?? notesExample;
}
