# ADR 026: Semântica do decoder de contratos (streaming, I7 aninhada, no_package e proto2)

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
A leitura dos contratos `.proto` em `vexrs-build` e a validação em `vexrs-policy` precisavam de regras explícitas para quatro casos descobertos na matriz de fixtures (H2.2 / §3.4 / §11 de `docs/HARDENING.md`):
1. Métodos com streaming (`client_streaming`, `server_streaming`, bidi).
2. Campos de escopo proibidos (I7, ex.: `tenant_id`, `user_id`) em mensagens aninhadas (achado E4).
3. Serviços declarados em `.proto` sem diretiva `package`.
4. Arquivos `.proto` com `syntax = "proto2"`.

## Alternativas
1. **Streaming:** (a) suportar com uma nova invariante I13; ou (b) rejeitar qualquer RPC com streaming na `v1.0`.
2. **I7 aninhada:** (a) adicionar `scan_depth` configurável em `ValidateOptions` (padrão `1` = nível superior, mantendo compatibilidade e evitando falsos positivos como `address.user_id`); ou (b) forçar varredura recursiva ilimitada por padrão.
3. **Sem `package` / `proto2`:** (a) rejeitar ambos explicitamente no `vexrs-build`/`vexrs check`; ou (b) aceitar com regras implícitas.

## Decisão
1. **Streaming (I13):** streaming é suportado na `v1.0` com a nova invariante **I13**:
   - `MethodDescriptorProto` lê `client_streaming` (campo 5) e `server_streaming` (campo 6) para `MethodInfo`.
   - Um método com `client_streaming` ou `server_streaming` **não pode** declarar `idempotent: true` (falha I13 no `vexrs check` / `vexrs-build` / boot).
   - O `rate` (quando presente) aplica-se por **abertura de stream**, não por frame individual.
2. **I7 aninhada (`scan_depth`):**
   - `FieldInfo` carrega os subcampos (`nested_fields`) da mensagem referenciada quando aplicável, preservando ciclos com guarda de profundidade.
   - `ValidateOptions` ganha `scan_depth: usize` com padrão **`1`** (nível superior), podendo ser aumentado explicitamente pelo projeto (ex.: `scan_depth: 2` ou `3`) mantendo a válvula `target: true` + `reason` (I12) por campo.
3. **Serviço sem `package`:** rejeitado explicitamente (`BuildCheckError::MissingPackage`), pois viola a identificação canônica `<app>.<superfície>.<feature>.vN` e a proteção de namespace no roteamento gRPC.
4. **`proto2`:** rejeitado explicitamente (`BuildCheckError::UnsupportedSyntax`), exigindo `syntax = "proto3"` (e preparando terreno seguro para `editions` futuras).

## Consequências
- `vexrs-policy` passa a validar **I1–I9, I11–I13** (com I10 no builder do `vexrs-server`).
- Contratos sem `package` ou em `proto2` falham já na leitura em `vexrs-build` / `vexrs check`.
- Projetos que queiram impedir `tenant_id`/`user_id` dentro de submensagens de requisição podem configurar `scan_depth > 1` no `ValidateOptions`.
