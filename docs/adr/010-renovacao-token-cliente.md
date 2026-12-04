# ADR 010: Renovação de token no cliente TypeScript

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
Tokens de sessão podem expirar ou ainda não estar presentes no momento do envio. Colocar lógica de refresh acoplada ao ciclo de vida HTTP pode gerar loops de retentativa, enquanto exigir controle manual em cada chamada quebra a ergonomia dos hooks.

## Alternativas
1. **Lógica inteiramente automática dentro de `contextInterceptor`**, acoplada a um formato fixo de resposta auth.
2. **Hook separado e injetado** (`refreshToken` opcional em `contextInterceptor` + callback `onUnauthenticated` em `errorInterceptor` com proteção contra disparos repetidos).

## Decisão
Adotar a alternativa **2**:
- O app injeta `getToken` e, opcionalmente, `refreshToken?: () => Promise<string | undefined>` em `contextInterceptor`.
- Caso `getToken` retorne `undefined`, `contextInterceptor` chama `refreshToken()` antes de montar o header `Authorization: Bearer ...`.
- Quando o servidor ainda assim retorna `Unauthenticated`, `errorInterceptor` dispara `onUnauthenticated` uma única vez por rajada.

## Consequências
- `@vexrs/client` continua agnóstico ao provedor de identidade (OAuth, cookie-BFF, Clerk, Auth0 etc.).
- Coberto por testes unitários em `packages/client/src/interceptors.test.ts`.
