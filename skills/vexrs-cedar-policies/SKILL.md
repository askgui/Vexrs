---
name: vexrs-cedar-policies
description: Configurar e auditar o motor de autorização plugável Cedar (`vexrs-cedar`), geração de `.cedarschema`, estágios `ENGINE_GATE`/`ENGINE_RESOURCE` e diagnóstico com `vexrs check` e `vexrs explain`.
---

# Vexrs: Políticas Cedar (Opt-in)

Use esta skill quando o projeto habilitar regras de autorização expressivas com `vexrs-cedar` além das regras base do `.proto`.

## 1. Estágios no `.proto` (`EnginePolicy`)

- `ENGINE_OFF`: apenas o `.proto` decide.
- `ENGINE_GATE`: avaliação grossa no `VexrsGateLayer` (o recurso é a entidade de escopo, ex.: `Vexrs::Tenant`).
- `ENGINE_RESOURCE`: avaliação fina no domínio via `request.authz()?` (exige `resource_type`, ex.: `"App::Order"`).
- `ENGINE_GATE_AND_RESOURCE`: avalia ambos os estágios.
- Serviços podem definir `default_engine_stage` em `ServicePolicy`; quando o motor é registrado em `Vexrs::builder().engine(...)`, nenhum método pode permanecer em `ENGINE_STAGE_UNSPECIFIED`.

## 2. Schema e Políticas `.cedar`

1. Gere e mantenha sincronizado o schema a partir dos `.proto`:
   - `vexrs gen --cedar-schema` (padrão: `policies/generated/vexrs.cedarschema`)
   - Use `--tenant-profile-type <TIPO>` e `--user-profile-type <TIPO>` quando enriquecer atributos via `EntityProvider`.
   - No CI, valide drift com `vexrs gen --cedar-schema --check`.
2. Escreva políticas em `policies/*.cedar` com `@id("...")` único e `@vexrs_reviewed("YYYY-MM-DD")`, removendo qualquer esqueleto `@vexrs_todo`.
3. Toda ação `ENGINE_GATE` / `ENGINE_RESOURCE` deve possuir ao menos uma política `permit` cobrindo o método e o estágio correspondente.

## 3. Wiring em Rust (`vexrs-cedar`)

- Construa o motor com `CedarEngine::builder()`:
  - `.schema(SchemaSource::...)` e `.policies(PolicySource::...)`
  - `.entity_provider(...)` (opcional, para atributos de domínio/perfil)
  - `.limits(EngineLimits::default())` e `.enforcement(Enforcement::Enforce | Enforcement::Shadow)`
- Registre no servidor via `Vexrs::builder().engine(engine)`.
- No handler/domínio de métodos com `RESOURCE`, passe `PolicyResource` (tipo + ID + `ResourceAttrs`) para `request.authz()?.authorize(...)` — nunca pule a checagem quando o estágio inclui `RESOURCE`.

## 4. Diagnóstico e Verificação

- Rode `vexrs check --engine cedar --report` (adicione `--deny-warnings` e `--review-days 90` no CI).
- Depure decisões offline com:
  `vexrs explain <Servico>/<Metodo> --engine cedar --as MEMBER --scope TENANT --resource-type App::Order --resource-attr status="open"`
- Valide em runtime com `TestApp::sweep` e `TestApp::prove_isolation`.
