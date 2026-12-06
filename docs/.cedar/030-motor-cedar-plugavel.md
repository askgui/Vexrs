# ADR 030: Motor de autorização Cedar como plugin opt-in

- **Status:** aceita (desenho); implementação pós-`v1.0`
- **Data:** 2026-12-05

## Problema
O [ADR-012](012-motor-autorizacao-plugavel.md) manteve o avaliador embutido na `v0.x` e deixou a extensão plugável (`OPA`/`Cedar`) como evolução pós-`v1.0`, sem escolher o motor nem o desenho. A política do `.proto` decide *quem pode chamar o método* (superfície, papel, escopo, API key), mas não consegue expressar regras que dependem de **atributos**: "só o autor edita a nota", "só se o plano do tenant inclui o recurso", "nunca em nota arquivada". Hoje essa parte fica em código de domínio escrito à mão em cada handler, fora do alcance de `vexrs check`, de `explain` e do teste de varredura.

Era preciso decidir: qual motor, em que ponto do pipeline ele entra, e como isso se encaixa no princípio de que o `.proto` é a fonte da verdade e que tudo falha fechado.

## Alternativas
1. **Manter só o avaliador embutido** (status quo do ADR-012). Zero custo novo, mas a autorização fina continua artesanal e invisível para o framework.
2. **OPA/Rego como primeiro plugin** (sidecar HTTP ou WASM). Ecossistema grande e flexível, mas traz dependência operacional (latência, disponibilidade, mais um ponto de falha) e dificulta o `explain` offline e os testes herméticos.
3. **Cedar em processo, como crate opt-in** (`vexrs-cedar`) sobre um trait neutro. Modelo principal/ação/recurso/contexto mapeia quase direto para `AuthorizedState` + método + dado; validação por schema; sem sidecar; análise de política disponível no ecossistema.
4. **Motor ou DSL próprios / Casbin.** Reinventa avaliação de política (superfície grande para erro) ou move a política para fora do contrato.
5. **Mover toda a autorização para o motor externo**, aposentando as opções do `.proto`. Contradiz o [ADR-001](001-politica-no-proto.md) e perderia as invariantes estáticas I1–I13.

## Decisão
Adotar a alternativa **3**, com as regras abaixo (detalhadas em [`docs/spec/cedar.md`](../spec/cedar.md)):

1. **Crate opt-in `vexrs-cedar`** implementando o trait neutro `AuthorizationEngine`, definido em `vexrs-server`. O `vexrs-server` não depende de `cedar-policy`; outros motores (`OPA`) poderão implementar o mesmo trait.
2. **O `.proto` continua sendo a fonte da verdade e o motor só restringe.** A decisão final é `estático ∧ motor`; se o gate estático negou, o motor não é consultado.
3. **Dois pontos de consulta**, declarados no `.proto` por método (`MethodPolicy.engine`, `ServicePolicy.default_engine_stage`): `GATE` (estágio novo entre rate limit e idempotência, recurso = entidade de escopo) e `RESOURCE` (no domínio, via `AuthzHandle` opaco ligado ao `AuthorizedState` e à ação do método).
4. **Falha fechada, inclusive para erro de avaliação de uma política isolada**: o Cedar ignora a política que erra, então qualquer erro em `diagnostics` torna a decisão uma negação, mesmo que o motor tenha respondido `Allow`.
5. **Principal e contexto só de dados verificados do servidor.** `EngineQuery` e `AuthzHandle` não têm construtor público; UIDs só por construtores tipados; política nunca vem de requisição.
6. **Schema Cedar gerado a partir do `.proto`** (`vexrs gen --cedar-schema`, com `--check` no CI), validação **estrita** de todas as políticas, e invariantes novas **I14–I18** (condicionais ao opt-in), incluindo "método com motor sem `permit` que o cubra impede o boot".
7. **Políticas só do operador**, em fonte embutida (padrão recomendado), diretório ou provedor custom; recarga atômica com validação prévia e retenção do snapshot anterior em caso de falha. Sem templates/políticas linkadas na v1.
8. **Isolamento entre tenants não é decidido por Cedar**: continua sendo `TenantScope` + RLS ([ADR-020](020-isolamento-persistencia.md)).
9. **Saída ao cliente com mensagens literais** ([ADR-016](016-mensagens-publicas-erro.md)); diagnósticos só no `SecurityEventSink` ([ADR-022](022-eventos-decisao-seguranca.md)) e no `vexrs explain` offline ([ADR-023](023-diagnostico-offline-explain.md)). Três novos `reason_code`: `ENGINE_DENIED`, `ENGINE_ERROR`, `ENGINE_NOT_CONSULTED`.
10. **Modo sombra apenas com prazo de expiração obrigatório**, para rollout seguro de regras novas.

## Consequências
- Regras por atributo passam a ser declaradas, validadas no build/boot, testadas em varredura e explicáveis offline, em vez de escondidas em handlers.
- O ADR-012 **permanece válido**: esta decisão o detalha e escolhe o motor. A fronteira "autorização fina por instância fica com o domínio" muda para "fica com o domínio **ou** com o plugin, de forma opt-in".
- Novo custo: dependência de terceiros (`cedar-policy`), com pin exato, `cargo-deny`/`cargo-audit` e revisão de changelog (versão da linguagem Cedar). A MSRV real da versão fixada precisa ser conferida contra `rust-version = "1.88"` ([ADR-029](029-politica-msrv.md)).
- O decoder manual do `vexrs-build` ([ADR-027](027-decoder-manual-e-protoc.md)) precisa ler os campos novos; um decoder que os ignore seria uma falha aberta silenciosa, então há fixture hostil e versão de modelo como trava.
- Limitações assumidas na v1 (ver spec §21): sem política por tenant ou templates, sem IP no contexto, replay idempotente não reconsulta `RESOURCE`, jobs assíncronos não consultam o motor, listagem filtrada por permissão em escala não resolvida.
- Testes obrigatórios: cenários de conformidade C-011..C-020, teste de "erro de política ⇒ negação" escrito antes da implementação, `compile_fail` para os tipos opacos, mapeamento exaustivo de `AuthorizedState`/`Actor`, benchmark do estágio novo.
- Revisão de segurança externa do estágio novo do gate e de `vexrs-cedar` antes de qualquer release (somada ao portão já listado no [roadmap](../roadmap.md)).
- A seção de posicionamento do [ADR-013](013-posicionamento-projetos-existentes.md) deve ser reverificada antes de divulgar o plugin.
