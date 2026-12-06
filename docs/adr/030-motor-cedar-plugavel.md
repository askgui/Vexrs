# ADR 030: Motor de autorização plugável e plugin Cedar opt-in (`vexrs-cedar`)

- **Status:** aceita (evolui [ADR 012](012-motor-autorizacao-plugavel.md))
- **Data:** 2026-12-06

## Problema
As invariantes estáticas do `.proto` (`I1`–`I13`) garantem autenticação, superfície, escopo, papel mínimo, uso de API key, rate limit e idempotência, mas regras ABAC entre atributos do domínio (planos, horários, posse de recurso, hierarquias e políticas auditáveis fora do código Rust) exigiam lógica ad-hoc dentro dos handlers sem cobertura nem verificação estática no build/boot.

## Alternativas
1. Acoplar `cedar-policy` diretamente em `vexrs-server` e torná-lo obrigatório para todos os projetos.
2. Definir um trait neutro no núcleo (`AuthorizationEngine` em `vexrs-server`) sem dependência externa alguma, e oferecer o crate plugável **opt-in** `vexrs-cedar` (`cedar-policy`) para times que precisem de ABAC/Cedar em processo.

## Decisão
Adotar a alternativa **2**:
- **Núcleo desacoplado:** `vexrs-server` expõe `AuthorizationEngine`, `EngineQuery`, `EngineDecision`, `PolicyResource`/`CedarResource`, `Allowed<T>` e `AuthzHandle`. Sem motor registrado, nada muda para projetos existentes (`EngineStage::Off`).
- **Nunca relaxa o `.proto`:** o gate estático (`I1`–`I13`) executa antes do estágio `GATE` (Stage 7b). Se uma regra estática negar, o motor nem é consultado; políticas no motor só podem restringir além do contrato.
- **Dois estágios explícitos:**
  - `ENGINE_GATE` (Stage 7b no portão, recurso é a entidade de escopo de `Vexrs`).
  - `ENGINE_RESOURCE` / `ENGINE_GATE_AND_RESOURCE` (decisão fina por instância via `req.authz().check(&resource)` no handler). Se o handler concluir com sucesso sem consultar o `AuthzHandle`, o gate substitui a resposta por `Internal` (`ENGINE_NOT_CONSULTED`) e não grava cache de idempotência.
- **Invariantes opt-in `I14`–`I18`:** ativadas apenas quando há motor registrado ou flag `--engine cedar` no CLI (`UNSPECIFIED` em estágio ativo é erro; método com `RESOURCE` precisa de `resource_type` válido no formato Cedar; `ANONYMOUS` e client/bidi streaming são rejeitados onde incompatíveis).
- **Plugin em processo (`vexrs-cedar`):** fixa `cedar-policy = "=4.15.0"` (validação estrita, proibição de templates com slots em políticas estáticas, `@id(...)`, sem parsing de UIDs via string, limites defensivos de memória/profundidade/timeout, falha fechada em qualquer erro de `diagnostics` ou `EntityProvider`, recarga atômica com retenção do snapshot anterior e modo sombra limitado a 30 dias).
- **Isolamento de MSRV:** `cedar-policy 4.x` exige Rust `1.89`, isolado em `vexrs-cedar` e `vexrs-cli` conforme [ADR 029](029-politica-msrv.md); os crates centrais permanecem em `1.88`.

## Consequências
- Projetos que não optam por Cedar mantêm zero dependências extras de compilação e MSRV `1.88`.
- Projetos opt-in ganham geração de schema (`vexrs gen --cedar-schema`), checagem de cobertura e revisão (`vexrs check --engine cedar`), simulação offline (`vexrs explain --engine cedar`) e conformidade `C-011`–`C-020`.
- Requer manutenção explícita das regras estritas de validação de schema/políticas em `vexrs-cedar` quando `cedar-policy` for atualizado.
