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

type ListWidgetsReqShape = {
  readonly $typeName: "fixture.v1.ListWidgetsRequest";
  pageSize: number;
};

type GetStatusReqShape = {
  readonly $typeName: "app.api.status.v1.GetStatusRequest";
};

type ListWidgetsRespShape = {
  readonly $typeName: "fixture.v1.ListWidgetsResponse";
  total: number;
};

type GenOut<Shape> = Omit<BaseOutput, "field" | "typeName"> & {
  field: Record<Exclude<keyof Shape, "$typeName" | "$unknown">, BaseOutput["field"][string]>;
  typeName: Shape extends { readonly $typeName: infer N extends string } ? N : string;
  readonly $codegenv2: { a: Shape; b: { jsonType?: unknown; validType?: unknown } };
};

declare const listWidgetsSchema: SchemaParam & {
  input: GenMsg<ListWidgetsReqShape>;
  output: GenOut<ListWidgetsRespShape>;
};
declare const getStatusSchema: SchemaParam & {
  input: GenMsg<GetStatusReqShape>;
  output: GenOut<ListWidgetsRespShape>;
};
declare const transport: VexrsTransport;

export function TestCases() {
  // 1. Com campos: passar input compila
  useQuery(listWidgetsSchema, { pageSize: 20 });

  // 2. Com campos: omitir input DEVE falhar na compilação
  // @ts-expect-error input obrigatório quando a requisição tem campos
  useQuery(listWidgetsSchema);

  // 3. Sem campos: omitir input compila
  useQuery(getStatusSchema);

  // 4. Mutation e Provider aceitam os tipos esperados
  const m = useMutation(listWidgetsSchema);
  void m;
  return VexrsProvider({ transport, children: null });
}
