import {
  TransportProvider,
  useMutation as connectUseMutation,
  useQuery as connectUseQuery,
  useTransport,
  type UseMutationOptions,
  type UseQueryOptions,
} from "@connectrpc/connect-query";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createElement, useMemo, type ReactElement, type ReactNode } from "react";

export { useTransport };
export type { UseMutationOptions, UseQueryOptions };

export type VexrsTransport = Parameters<typeof TransportProvider>[0]["transport"];

export interface VexrsProviderProps {
  transport: VexrsTransport;
  queryClient?: QueryClient;
  children: ReactNode;
}

/** Provider raiz do Vexrs: configura transporte gRPC-Web e TanStack Query (spec §9.3). */
export function VexrsProvider({
  transport,
  queryClient,
  children,
}: VexrsProviderProps): ReactElement {
  const client = useMemo(() => queryClient ?? new QueryClient(), [queryClient]);

  return createElement(
    TransportProvider,
    { transport },
    createElement(QueryClientProvider, { client }, children),
  );
}

type AnyUnaryMethod = Parameters<typeof connectUseQuery>[0];
type DescMsg = AnyUnaryMethod["input"];

type ConnectQueryInput<I extends DescMsg, O extends DescMsg> = Exclude<
  Parameters<typeof connectUseQuery<I, O>>[1],
  undefined
>;

type NonTokenInput<T> = T extends { readonly $typeName?: string } ? T : never;
type RequestFields<T> = Omit<NonTokenInput<T>, "$typeName" | "$unknown">;

/** `true` quando a mensagem de requisição possui ao menos um campo declarado. */
export type HasRequestFields<I extends DescMsg, O extends DescMsg = DescMsg> = [
  keyof RequestFields<ConnectQueryInput<I, O>>,
] extends [never]
  ? false
  : true;

/**
 * Wrapper tipado sobre `useQuery` do `@connectrpc/connect-query`.
 * Quando a requisição tem campos, o parâmetro `input` é obrigatório (spec §9.3, §13.4).
 */
export function useQuery<
  I extends DescMsg,
  O extends DescMsg,
  SelectOutData = ReturnType<typeof connectUseQuery<I, O>>["data"] extends infer D
    ? NonNullable<D>
    : never,
>(
  schema: Parameters<typeof connectUseQuery<I, O, SelectOutData>>[0],
  ...args: HasRequestFields<I, O> extends true
    ? [
        input: ConnectQueryInput<I, O>,
        options?: UseQueryOptions<O, SelectOutData>,
      ]
    : [
        input?: ConnectQueryInput<I, O>,
        options?: UseQueryOptions<O, SelectOutData>,
      ]
): ReturnType<typeof connectUseQuery<I, O, SelectOutData>> {
  return connectUseQuery(schema, args[0], args[1]);
}

/** Wrapper tipado sobre `useMutation` do `@connectrpc/connect-query` (spec §9.3). */
export function useMutation<I extends DescMsg, O extends DescMsg, Ctx = unknown>(
  schema: Parameters<typeof connectUseMutation<I, O, Ctx>>[0],
  options?: UseMutationOptions<I, O, Ctx>,
): ReturnType<typeof connectUseMutation<I, O, Ctx>> {
  return connectUseMutation(schema, options);
}
