// @vexrs/react (esqueleto). Planejado para a v0.4 (spec §9.3):
//
//  - <VexrsProvider transport={...}>
//  - useQuery(method, input): input OBRIGATÓRIO quando a requisição tem campos
//    (erro de tipo se faltar), sobre @connectrpc/connect-query.
//  - useMutation(method): gera idempotency-key automática para métodos `idempotent`.
export {};
