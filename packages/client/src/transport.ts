import type { Interceptor, Transport } from "@connectrpc/connect";
import { createGrpcWebTransport } from "@connectrpc/connect-web";

export interface VexrsTransportOptions {
  baseUrl: string;
  interceptors?: Interceptor[];
}

/**
 * Transporte do navegador. Na v0.x é gRPC-Web (tonic-web no servidor), não o
 * protocolo Connect (spec §10.6, ADR-014).
 */
export function createVexrsTransport(options: VexrsTransportOptions): Transport {
  return createGrpcWebTransport({
    baseUrl: options.baseUrl,
    interceptors: options.interceptors ?? [],
  });
}
