import type { VexrsTransport } from "../src/index.js";
import { useMutation, useQuery, VexrsProvider } from "../src/index.js";

type SchemaParam = Parameters<typeof useQuery>[0];
type BaseInput = SchemaParam["input"];
type BaseOutput = SchemaParam["output"];

type GenMsg<Shape> = Omit<BaseInput, "field" | "typeName"> & {
  field: Record<Exclude<keyof Shape, "$typeName" | "$unknown">, BaseInput["field"][string]>;
  typeName: Shape extends { readonly $typeName: infer N extends string } ? N : string;
  readonly $codegenv2: { a: Shape; b: { jsonType?: unknown; validType?: unknown } };
};

type ListNotesReqShape = {
  readonly $typeName: "app.api.notes.v1.ListNotesRequest";
  pageSize: number;
};

type GetStatusReqShape = {
  readonly $typeName: "app.api.status.v1.GetStatusRequest";
};

type ListNotesRespShape = {
  readonly $typeName: "app.api.notes.v1.ListNotesResponse";
  total: number;
};

type GenOut<Shape> = Omit<BaseOutput, "field" | "typeName"> & {
  field: Record<Exclude<keyof Shape, "$typeName" | "$unknown">, BaseOutput["field"][string]>;
  typeName: Shape extends { readonly $typeName: infer N extends string } ? N : string;
  readonly $codegenv2: { a: Shape; b: { jsonType?: unknown; validType?: unknown } };
};

declare const listNotesSchema: SchemaParam & {
  input: GenMsg<ListNotesReqShape>;
  output: GenOut<ListNotesRespShape>;
};
declare const getStatusSchema: SchemaParam & {
  input: GenMsg<GetStatusReqShape>;
  output: GenOut<ListNotesRespShape>;
};
declare const transport: VexrsTransport;

export function TestCases() {
  // 1. Com campos: passar input compila
  useQuery(listNotesSchema, { pageSize: 20 });

  // 2. Com campos: omitir input DEVE falhar na compilação (spec §13.4)
  // @ts-expect-error input obrigatório quando a requisição tem campos
  useQuery(listNotesSchema);

  // 3. Sem campos: omitir input compila
  useQuery(getStatusSchema);

  // 4. Mutation e Provider aceitam os tipos esperados
  const m = useMutation(listNotesSchema);
  void m;
  return VexrsProvider({ transport, children: null });
}
