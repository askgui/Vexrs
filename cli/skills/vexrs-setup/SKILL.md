---
name: vexrs-setup
description: Configurar ambiente e projeto Vexrs com `vexrs doctor`, `vexrs new app`, `build.rs` (`vexrs-build` + `tonic-prost-build`), pipeline Tower/Tonic (`VexrsGateLayer`) e provedores de autenticação/stores.
---

# Vexrs: Setup de Projeto e Wiring do Servidor

Use esta skill ao inicializar uma aplicação Vexrs, diagnosticar toolchain ou configurar o pipeline do servidor. Os verificadores do framework (`vexrs doctor`, `vexrs check`, `Vexrs::builder().build()`) são o árbitro final.

## 1. Pré-requisitos e Diagnóstico

1. Execute `vexrs doctor` (ou `vexrs doctor --strict` no CI) para validar:
   - `rustc` e `cargo`
   - `protoc` (`>= 3.15`; verifique a variável `PROTOC` se houver instalação antiga no `PATH`)
   - `node`, `pnpm` e `buf` (necessários quando o projeto usa frontend Web em TypeScript)
2. Crie o projeto com:
   - `vexrs new app <nome>` (gera servidor Rust, contratos base `proto/vexrs/...`, frontend `web/` e `.agents/skills/`)
   - Passe `--no-web` para projetos somente backend gRPC (sem `web/`, `buf.yaml`, `buf.gen.yaml` ou `tonic-web`).
   - Em projetos existentes, inicialize/atualize skills com `vexrs skills init` / `vexrs skills update`.

## 2. Build e Descriptor (`server/build.rs`)

- `server/build.rs` deve executar `vexrs_build::write_descriptor_and_check` para validar políticas `.proto` e gravar `vexrs_descriptor.bin` em `OUT_DIR` (nunca re-codifique o descriptor via `prost_types`, pois isso descarta custom options).
- Compile os `.proto` da aplicação com `prost_build::Config::new()` (`protoc_executable(vexrs_build::resolve_protoc())`) + `tonic_prost_build::configure()`.
- Em `server/src/lib.rs`, embuta os bytes brutos via `include_bytes!(concat!(env!("OUT_DIR"), "/vexrs_descriptor.bin"))`.

## 3. Pipeline do Servidor e Autenticação

- Registre todo serviço RPC no `Vexrs::builder()` via `.service_name(...)` usando `NamedService::NAME` e nas `Routes` do Tonic.
- Ordem recomendada das camadas Tower no `tonic::transport::Server`:
  1. `CorsLayer` (via `VEXRS_ALLOWED_ORIGINS`; nunca `AllowOrigin::Any` em produção) e `GrpcWebLayer` quando Web estiver habilitado
  2. `VexrsTelemetryLayer`
  3. `StripSourceDetailsLayer` (remove `x-vexrs-source-details-bin` e `DomainOrigin` antes do cliente)
  4. `VexrsGateLayer` (portão de autenticação, escopo, papel e rate limit)
- Configure `Authenticator` (`JwtBearer`, `ApiKeyAuthenticator`, `ScopedTokenAuthenticator`) e `ContextResolver` em `server/src/auth.rs` mantendo comportamento **fail-closed** em produção.
- Para múltiplas réplicas (`DeploymentMode::MultiInstance` ou `VEXRS_REPLICAS > 1`), conecte backends compartilhados (`vexrs-store-redis` via `VEXRS_REDIS_URL`); `Vexrs::builder().build()` recusa stores em memória no boot.

## 4. Verificação Obrigatória

- Rode `vexrs doctor`, `vexrs check --report`, `cargo test --workspace` e (quando houver Web) `pnpm --dir web typecheck`.
