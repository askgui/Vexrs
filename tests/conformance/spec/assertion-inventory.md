# Inventário de asserções dos testes de conformidade atuais

Inventário de equivalência produzido na Fase 0 do [ADR 036](../../../docs/adr/036-suite-de-conformidade-independente.md) antes da migração para o formato canônico executável.

## 1. `crates/vexrs-testing/tests/security_suite.rs` (`C-001`..`C-010`)

| Cenário | Chamada / entrada | Asserções originais em Rust | Destino na suíte / adaptador |
|---|---|---|---|
| `C-001` | `WidgetService/ListWidgets`, sem credencial (`anonymous`) | `Code::Unauthenticated` | `scenarios/core.json` (`C-001`, tier `W`) |
| `C-002` | `WidgetService/CreateWidget`, `Bearer usr_a`, `org_a/ten_a`, `idempotency-key: 0123456789ab` | `Code::Ok`; `router.last_actor` contém `usr_a` | `scenarios/core.json` (`C-002`, tier `W`, método `WhoAmI`/`Echo` devolvendo ator e tenant no corpo) |
| `C-003` | `WidgetService/ListWidgets`, `Bearer usr_a`, `org_b/ten_b` | `Code::PermissionDenied` | `scenarios/core.json` (`C-003`, tier `W`) |
| `C-004` | `WidgetService/ListWidgets`, `Bearer usr_b`, `org_b/ten_b` (após seed no tenant A) | `Code::NotFound`; `!has_source_details()`; `grpc-message` não contém `"SELECT"` | `scenarios/core.json` (`C-004`, tier `W`, canário de não vazamento) |
| `C-005` | `WidgetService/DeleteWidget`, `x-api-key: key_secret_999`, `org_a/ten_a` (`api_key: DENIED`) | `Code::PermissionDenied` | `scenarios/core.json` (`C-005`, tier `W`) |
| `C-006` | `WidgetService/DeleteWidget`, `Bearer usr_a` (`Member`), `org_a/ten_a` (`min_role: ADMIN_ROLE`) + `app.explain(...)` | `Code::PermissionDenied`; `app.explain` retorna `allowed == false`, `reason_code == Some("INSUFFICIENT_ROLE")` | `scenarios/core.json` (`C-006`, tiers `W`, `E` com `INSUFFICIENT_ROLE`); verificação adicional de `app.explain()` permanece em Rust (`adapters: [rust]`) |
| `C-007` | 2x `WidgetService/CreateWidget`, `Bearer usr_a`, `org_a/ten_a`, mesma `idempotency-key: 0123456789ab` | 1ª `Code::Ok`; 2ª `Code::Ok` + `x-vexrs-idempotent-replay: true`; `router.create_calls == 1` | `scenarios/core.json` (`C-007`, tier `W`, contador de execuções retornado no corpo) |
| `C-008` | 3x `StatusService/GetStatus` (limite 2/60s `ByIp`), mesmo IP remoto, 3ª com `x-forwarded-for` falso | 2x `Code::Ok`; 3ª `ResourceExhausted` + header `retry-after`; evento `RateLimited` | `scenarios/core.json` (`C-008`, tiers `W`, `E`, perfil `rate-low`) |
| `C-009` | `WidgetService/ListWidgets`, `Bearer usr_a` + `x-api-key: key_secret_999`, `org_a/ten_a` | `Code::Unauthenticated`; evento `CredentialConflict` | `scenarios/core.json` (`C-009`, tiers `W`, `E`, perfil `credentials-strict`) |
| `C-010` | `InternalService/Sync`, `Bearer usr_admin`, `org_a/ten_a` (`surface: INTERNAL`) | `Code::PermissionDenied`; evento `SurfaceMismatch` | `scenarios/core.json` (`C-010`, tiers `W`, `E`) |
| *(auxiliar)* | Revogação via `RoleCache::invalidate_user("usr_a")` | Antes `Code::Ok`; após revogação + invalidação `Code::PermissionDenied` | Teste unitário/integração Rust específico de `RoleCache` em `security_suite.rs` |
| *(auxiliar)* | Eventos de segurança sem vazamento de segredos | `assert_no_secrets(&["key_secret_999", "Bearer"])` | Invariante transversal nos eventos NDJSON do runner + teste Rust em `security_suite.rs` |
| *(auxiliar)* | Isolamento de chave de idempotência por ator no mesmo tenant (`usr_admin` após `usr_a`) | `Code::Ok`, `!is_replayed()`, `create_calls` incrementa | Mantido como cenário/teste de isolamento de idempotência em `security_suite.rs` e coberto em `core.json` / `protocol.json` |
| *(auxiliar)* | `strip_source_details_never_leaks_internal_display_across_all_error_codes` | Códigos 1..16 sem `x-vexrs-source-details-bin` e sem string interna | Teste Rust de camada em `security_suite.rs` + cenário de fio `Internal` em `protocol.json` (`C-025`) |

## 2. `crates/vexrs-cedar/tests/conformance.rs` (`C-011`..`C-020`)

| Cenário | Setup / entrada | Asserções originais em Rust | Destino na suíte / adaptador |
|---|---|---|---|
| *(meta)* | `conformance_yaml_lists_c001_through_c020` | `SCENARIOS_YAML.contains("id: C-001..C-020")` | Substituído por validação de schema, unicidade e execução real dos cenários |
| *(legado)* | `app_free.sweep_policy().await` | Varredura legada sem `reason_code` | Substituído por `app_free.sweep(&SweepOptions::default()).await.assert_clean()` |
| `C-011` | `ConfService/GatePaid`, `Role::Admin`, `org_a/ten_a`, `PlanProvider(plan="free")`, `Enforce` | `Code::PermissionDenied`; evento `ENGINE_DENIED` (`engine:gate`) | `scenarios/engine.json` (`C-011`, tiers `W`, `E`, capability `engine`, perfil `engine-gate-free`) |
| `C-012` | `ConfService/GatePaid`, `Role::Member`, `org_a/ten_a`, `PlanProvider(plan="free")` | `Code::PermissionDenied`; evento `INSUFFICIENT_ROLE`; **nenhum** evento com `layer.starts_with("engine:")` | `scenarios/engine.json` (`C-012`, tiers `W`, `E`, capability `engine`, observável negativo `forbidden_event_layers_prefix: "engine:"`) |
| `C-013` | `ConfService/RuntimeEvalError`, `Role::Member`, `org_a/ten_a` (overflow em runtime Cedar) | `Code::Internal`; evento `ENGINE_ERROR` | `scenarios/engine.json` (`C-013`, tiers `W`, `E`, capability `engine`, perfil `engine-eval-error`) |
| `C-014` | `ConfService/GatePaid`, `Role::Admin`, `org_a/ten_a`, `PlanProvider(fail=true)` | `Code::Internal`; evento `ENGINE_ERROR` | `scenarios/engine.json` (`C-014`, tiers `W`, `E`, capability `engine`, perfil `engine-provider-failure`) |
| `C-015` | `ConfService/ForbidWins`, `Role::Member`, `org_a/ten_a` (`permit` + `forbid`) | `Code::PermissionDenied`; evento `ENGINE_DENIED` | `scenarios/engine.json` (`C-015`, tiers `W`, `E`, capability `engine:cedar`) |
| `C-016` | `ConfService/UpdateWidget` (`RESOURCE`), `as_outsider()`, `permit` amplo | `Code::PermissionDenied`; evento `NOT_A_MEMBER` | `scenarios/engine.json` (`C-016`, tiers `W`, `E`, capability `engine`) |
| `C-017` | `ConfService/UpdateNote`, `Mode::ReservedAttr` (`tenant` em `CedarResource::attrs`) | `Code::Internal`; evento `ENGINE_ERROR` | `scenarios/engine.json` (`C-017`, tiers `W`, `E`, capability `engine:cedar`, perfil `engine-reserved-attr`, `adapters: [rust, wire]` no fixture/adaptador) |
| `C-018` | `ConfService/UpdateNote`, `Mode::ForgotCheck` (handler retorna Ok sem `authz().check`) | `Code::Internal`; evento `ENGINE_NOT_CONSULTED` (+ não cachear idempotência) | `scenarios/engine.json` (`C-018`, tiers `W`, `E`, capability `engine`, perfil `engine-forgot-check`) |
| `C-019` | `Vexrs::builder().policy_model(model).build()` sem motor | `Err(BuildError::Violations(vs))` contendo `Invariant::I15` | `scenarios/engine.json` (`C-019`, tier `B`, capability `engine`, perfil `engine-misconfigured`; checagem detalhada de `BuildError` em Rust `adapters: [rust]` e contrato de exit code ≠ 0 + linha estruturada no runner) |
| `C-020` | `ConfService/GatePaid`, `Role::Admin`, `Enforcement::Shadow`, `plan="free"` | `Code::Ok`; evento com `layer == "engine:shadow"` e `reason_code == "ENGINE_DENIED"` | `scenarios/engine.json` (`C-020`, tiers `W`, `E`, capability `engine:shadow`, perfil `engine-shadow`) |
