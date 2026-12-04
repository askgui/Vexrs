# ADR 013: Posicionamento frente a projetos existentes

- **Status:** aceita (revisar e redatar a cada release pública)
- **Data:** 2026-12-04

## Problema
A ideia central do Vexrs — declarar política de acesso em extensões `.proto` e impedir que o servidor suba quando a política estiver incompleta — possui precedentes em outros ecossistemas (especialmente Go) e utilitários próximos em Rust. Omitir trabalhos relacionados gera afirmações imprecisas de originalidade; misturar escopos diferentes gera comparação injusta.

## Alternativas
1. **Omitir referências externas** na documentação e descrever o mecanismo como inédito.
2. **Manter a seção explícita de trabalhos relacionados (§1.6)** com data de verificação, apontando semelhanças e diferenças reais de ecossistema, e revisá-la antes de cada release pública.

## Decisão
Adotar a alternativa **2**:
- Documentar claramente na §1.6 da especificação/whitepaper os projetos mais próximos observados até **2026-12-04**:
  - `infobloxopen/devedge-sdk` (Go): referência conceitual mais próxima (anotação fail-closed `(infoblox.authz.v1.rule)` em `MethodOptions`, recusa em subir se método não tiver política, isolamento por tenant e outbox transacional).
  - `stevecallear/grappa` (Go): autorização por `MethodOptions` aplicada via interceptor JWT.
  - `o3co/grpc.authz` (Go): opções no `.proto` com adaptadores para OPA/Cedar.
  - Casbin gRPC / `casbin-envoy-authz`: autorização em interceptor ou proxy externo com política fora do `.proto` (contraste direto com o ADR-001).
  - `proto-build-kit` (Rust): helper de `build.rs` com `protox` + `prost-reflect` + `tonic-prost-build` que preserva valores de `MethodOptions` e prova a viabilidade da abordagem em Rust (§8, alternativa para quando houver `crates.io`).
- Toda afirmação pública sobre o diferencial do Vexrs deve restringir-se ao conjunto específico entregue (política fail-closed em `.proto` em **Rust/tonic** + verificação build/boot + `#[derive(VexrsError)]` + clientes TypeScript/React `@vexrs/client`/`@vexrs/react` + harness `vexrs-testing` + `vexrs-store`/`vexrs-outbox` integrados).

## Consequências
- Antes de publicar `v1.0` ou divulgar novos comunicados, a data e o status da §1.6 devem ser reverificados.
- Nenhuma documentação do repositório deve reivindicar ineditismo absoluto sobre "política no `.proto`".
