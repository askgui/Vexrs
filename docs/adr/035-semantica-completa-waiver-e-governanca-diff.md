# ADR 035: Semântica completa do `vexrs diff`, waivers versionados e formato de saída

- **Status:** proposta (evolui [ADR 033](033-vexrs-diff-como-gate-de-pr.md) e [ADR 034](034-diff-ref-git-protoc-e-cedar.md))
- **Data:** 2026-12-07

## Problema
Após os [ADR 033](033-vexrs-diff-como-gate-de-pr.md) e [ADR 034](034-diff-ref-git-protoc-e-cedar.md), o `vexrs diff` ainda apresenta lacunas de detecção e semântica no modelo `.proto`:
- `scope_rank` impõe uma hierarquia artificial incompatível com o [ADR 003](003-escopo-nao-multitenant.md) (onde os escopos são categorias distintas), gerando falsos positivos e falsos negativos;
- `surface` não sinaliza `API <-> PORTAL` nem `* -> UNSPECIFIED`, e serviços sem `ServicePolicy` não têm alerta dedicado;
- `ADICIONADO` alerta apenas `ANONYMOUS` e omite demais atributos, enquanto `REMOVIDO` não exibe a política perdida;
- renomeações ou troca de versão de pacote (`v1` → `v2`) perdem correlação;
- `FieldPolicy.target` (exceções de I7, [ADR 015](015-excecoes-i7-target.md)), `rate.key`, `rate.per_seconds = 0`, `idempotent: false -> true`, streaming e mudanças no `ServicePolicy` ficam invisíveis ou sub-sinalizados;
- não há mecanismo legítimo de aceite explícito (waiver) para aberturas intencionais, validação prévia dos modelos comparados, metadados completos no JSON (`schema_version`) nem seleção de idioma (`--lang`).

## Alternativas
1. **Waiver via option no `.proto`:** acoplaria metadados de aprovação de PR ao contrato de fio e exigiria novas extensões além do intervalo de [ADR 009](009-numeros-extensao-protobuf.md).
2. **Arquivo versionado de waivers (`.vexrs/waivers.toml`) + semântica alinhada aos ADRs existentes:** mantém o `.proto` limpo, permite proteção via `CODEOWNERS` e resolve as lacunas de detecção em uma única matriz consistente.

## Decisão
Adotar a alternativa **2**:

- **Waivers versionados (A4):** o arquivo opcional `.vexrs/waivers.toml` (auto-detectado na raiz do repo quando presente, ou informado via `--waivers <ARQ>`) declara blocos `[[waiver]]` com `method` (ou `policy_id`), `field` opcional, `reason` obrigatório, `owner` obrigatório e `expires = "YYYY-MM-DD"` opcional. Waivers válidos e não expirados marcam o item como `waived: true` (ainda visível nos relatórios, sem reprovar o gate). Waiver malformado ou expirado falha com código `2`.
- **Regra única para `UNSPECIFIED` (B9):** qualquer campo no alvo com valor `UNSPECIFIED` (ou `rate.per_seconds == 0`) é `ABERTURA`.
- **`scope` sem hierarquia (B8, [ADR 003](003-escopo-nao-multitenant.md)):** `-> NONE` ou `-> UNSPECIFIED` é `ABERTURA`; qualquer troca entre categorias válidas (`TENANT`, `ORGANIZATION`, `USER`, `RESOURCE`) é `REVISAR`.
- **`surface` (B7):** `INTERNAL -> *`, `ADMIN -> API|PORTAL|UNSPECIFIED` e `* -> UNSPECIFIED` são `ABERTURA`; `API <-> PORTAL` e demais trocas horizontais são `REVISAR`; estreitamento para `INTERNAL` ou `ADMIN` (vindo de `API`/`PORTAL`) é informativo.
- **Serviços e métodos `ADICIONADO`/`REMOVIDO` (B3–B6, B15):**
  - Serviço sem `ServicePolicy` é sinalizado como `ABERTURA`; alterações em `ServicePolicy` (`surface`, `default_scope`, `default_engine_stage`) e serviços inteiros adicionados/removidos ganham entrada própria de serviço.
  - `ADICIONADO` exibe todos os campos efetivos da política e marca `ABERTURA` para `auth: ANONYMOUS|UNSPECIFIED`, `api_key: ALLOWED|UNSPECIFIED`, `min_role: UNSPECIFIED`, `scope: UNSPECIFIED|NONE`, `surface: UNSPECIFIED`, `min_role: MEMBER` em `ADMIN`/`INTERNAL`, ou `ANONYMOUS` sem `rate`; e `REVISAR` para `api_key: ALLOWED` em geral ou `engine: OFF` quando o serviço define `default_engine_stage` ativo.
  - `REMOVIDO` exibe os campos da política anterior e correlaciona heuristicamente pares `REMOVIDO` + `ADICIONADO` com mesmo nome de método ou mudança de versão (`v1` → `v2`) para alertar enfraquecimento após cópia/renomeação.
- **Demais campos (B10, B12–B14):**
  - `rate`: mudança de `key` → `REVISAR`; remoção ou `per_seconds == 0` → `ABERTURA`.
  - `idempotent`: `false -> true` → `REVISAR` (ativa replay em cache); `true -> false` → informativo.
  - `FieldPolicy.target` ([ADR 015](015-excecoes-i7-target.md)): adicionar `target: true` → `ABERTURA`; alterar só `reason` → `REVISAR`; remover → informativo.
  - Streaming (`client_streaming`/`server_streaming`): ativação → `REVISAR`; `read_only` e lista de campos de requisição entram no snapshot (informativos).
- **Validação prévia e `schema_version` (B17, B19, B20):** `diff` executa `vexrs_policy::validate()` em base e alvo anexando contagens/avisos ao relatório sem abortar em violações `I1`–`I13` (para que `PolicyRemoved`/`AddedWithoutPolicy` continuem visíveis); compara `PolicyModel::schema_version` (divergência → `REVISAR`); e remove o ramo morto de `opening_count()`.
- **Saída, JSON e idioma (F3–F5):** reutiliza `vexrs_policy::report::json_escape`; o JSON recebe `schema_version`, `tool_version`, `base_source`/`target_source`, `gate`, `model_schema_versions`, `validation`, `services` e campo `rule` (invariante/ADR) em cada achado. Texto e Markdown aceitam `--lang <pt|en>` (padrão `pt`) e exibem o código da regra (`I1`, `ADR-003`, etc.).

## Consequências
- Todos os mutantes enfraquecedores ou de troca de categoria gerados por `vexrs_testing::mutate()` passam a ser sinalizados pelo `diff` como `ABERTURA` ou `REVISAR`, viabilizando teste de propriedade entre os dois pacotes.
- Projetos que aceitam uma abertura intencional devem versionar `.vexrs/waivers.toml` com revisão em `CODEOWNERS` em vez de desligar o gate com `--fail-on none`.
- A adição de `services`, `validation`, `gate` e `schema_version` no JSON é aditiva; consumidores antigos de `changed_methods`, `openings`, `reviews`, `methods` e `cedar` continuam compatíveis.
