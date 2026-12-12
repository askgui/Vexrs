# ADR 037: Teste de carga orientado à política (`vexrs loadtest`)

- **Status:** proposta
- **Data:** 2026-12-12

## Problema

O Vexrs verifica a segurança de cada método de forma estática (`vexrs check`, [ADR 019](019-verificacao-build-e-boot.md)) e dinâmica em processo (`TestApp::sweep`, `prove_isolation`, [ADR 032](032-diagnostico-causal-em-testes.md)), e a suíte de conformidade exercita o fio com poucas requisições ([ADR 036](036-suite-de-conformidade-independente.md)). Nada responde a duas perguntas de produção:

1. **Capacidade:** quantos usuários simultâneos o serviço aguenta dentro de critérios de latência e erro?
2. **Segurança sob concorrência:** o isolamento entre tenants, a negação por papel e o cache de idempotência continuam corretos quando o gate, os stores e o banco estão saturados?

Um gerador de requisições genérico responde mal a ambas: não conhece a política (o `ResourceExhausted` do rate limit é lido como "o servidor quebrou"), não distingue uma negação **esperada** de uma falha, e uma negação que volta com sucesso sob carga passa despercebida porque o status HTTP é `200`.

## Alternativas

1. **Gerar scripts para uma ferramenta externa de carga:** reaproveita um motor maduro, mas cria uma segunda cadeia de ferramentas (instalação, linguagem de script, licença própria), perde o acesso direto ao `PolicyModel` em tempo de execução e transfere a classificação de resultados (shed, violação, replay) para scripts difíceis de testar.
2. **Estender `vexrs-testing` (`TestApp`):** mantém tudo em processo, porém não exercita o fio real, os stores remotos nem a rede, que são justamente onde a carga quebra.
3. **Crate nativo `vexrs-loadtest` + subcomando `vexrs loadtest` (escolhida):** um único binário, acesso ao `PolicyModel`, classificação testável em Rust e relatórios no mesmo idioma do restante da CLI.

## Decisão

- **D1 — Entrega.** Novo crate `vexrs-loadtest` (biblioteca) consumido pelo subcomando `vexrs loadtest <init|plan|run>`. Não é dependência de `vexrs-server`; só a CLI o inclui.
- **D2 — Modelo de carga.** Modelo **fechado**: N usuários virtuais simultâneos, cada um com uma *persona* (credencial + `x-vexrs-context`) que percorre *jornadas* (listas de métodos unários do contrato) com pausas de "pensar" uniformes. Modos `smoke`, `hold` e `staircase`. A rampa de entrada de cada nível não é medida.
- **D3 — Taxonomia de resultados.** Cada resposta é comparada com o `expect` do passo (padrão `Ok`):
  - `Ok` e `ExpectedDenial` são sucesso;
  - `Shed` (`ResourceExhausted` inesperado) e `Contention` (`Aborted` inesperado) contam como erro, mas o relatório atribui a causa ao gate de taxa, não à capacidade;
  - `Unexpected`, `Transport` e `Timeout` são erros;
  - **Violação** (tolerância zero, não configurável, reprova o nível): negação esperada que retornou `Ok`; recurso de outro tenant com `PermissionDenied` quando se esperava `NotFound` (vazamento de existência); segunda chamada com a mesma `idempotency-key` sem `x-vexrs-idempotent-replay: true`.
- **D4 — Critérios e validade.** Critérios configuráveis: p95, p99, taxa de erro. Se o atraso p99 entre o instante agendado e o real dos usuários virtuais exceder `max_client_lag_ms`, o nível é **inválido** (o gerador é o gargalo) e não aprova nem reprova o servidor. O veredito de `staircase` informa o maior prefixo de níveis aprovados, o primeiro nível que falhou, o método mais suspeito e uma leitura baseada em evidências medidas (rate limit, timeouts, vazão estagnada).
- **D5 — Análise prévia pela política (`plan`).** Antes de gerar carga, cruza a configuração com o `PolicyModel`: método existe e é unário, tem política, superfície não é `INTERNAL`, `api_key` não é `DENIED`, papel declarado atende `min_role`, escopo exige `context`, escrita exige `allow_writes`, idempotência coerente, **corpo não carrega identidade** (regra dura do projeto), e prevê a partir de quantos usuários o `rate` (`BY_IP`, `BY_ACTOR`, `BY_TENANT`) passa a mascarar a medição. `run` repete a análise e aborta com erros.
- **D6 — Credenciais.** Somente por variável de ambiente (`token_env`, `secret_env`, `${env:NOME}`); valores sensíveis usam tipos com `Debug`/`Display` redigidos e cabeçalhos marcados como sensíveis; nada é gravado em relatórios. `bearer_hs256_test` assina JWT de teste e só deve ser usado contra servidores de teste.
- **D7 — Guarda de alvo.** Alvo loopback/rede privada roda direto. Outro host exige `environment = "staging"|"production"` e `--confirm-host` idêntico ao host; `production` exige `--allow-production`. `[safety]` limita usuários e duração e desliga escritas por padrão. É proteção contra **acidente**, não prova de propriedade: a barreira contra abuso continua sendo o rate limit do servidor.
- **D8 — Transporte.** gRPC sobre HTTP/2 (h2c) e gRPC-Web sobre HTTP/1.1, sem TLS e sem streaming nesta versão. Respostas sem `grpc-status` são mapeadas do HTTP (`429`→`ResourceExhausted` etc.); `200` sem `grpc-status` é erro.
- **D9 — Dependências e MSRV.** Sem `unsafe`. Novas dependências de terceiros (10 pacotes no lock): `prost-reflect` (+ `ordered-float`, `serde-value`; codifica JSON canônico para protobuf a partir do descriptor), `toml` 0.8 (+ `toml_edit`, `toml_datetime`, `toml_write`, `serde_spanned`, `winnow`) e `signal-hook-registry` (feature `signal` do `tokio`). `hyper`, `hyper-util`, `tokio`, `prost`, `serde`, `serde_json`, `hmac`, `sha2`, `base64` já estavam no grafo. Todas com licenças permitidas pelo `deny.toml`. MSRV `1.89`, igual ao da CLI ([ADR 029](029-politica-msrv.md)).
- **D10 — Skill.** `skills/vexrs-load-test` (espelhado em `cli/skills/`) é distribuída com `vexrs new app` e `vexrs skills init|update` ([ADR 021](021-skills-agentes-ia.md)).

## Consequências

- O projeto passa a ter um veredito de capacidade e uma prova de segurança sob concorrência reproduzíveis, no mesmo binário da CLI.
- `init` gera o arquivo a partir da política; escritas e sonda de isolamento saem comentadas para exigir decisão consciente.
- **Testes:** unitários (classificação, estatística, configuração, protocolo, guarda de alvo, análise prévia, relatório, gerador); ponta a ponta com um gate simulado em gRPC e gRPC-Web (violações, shed, replay, timeout, transporte, escada, interrupção, vazamento de segredos); e validação manual contra `vexrs-conformance-fixture`: perfil `default` aprova, `--break gate-off` e `--break skip-membership` são reprovados por violações, `rate-low` é atribuído ao rate limit.
- **Limitações assumidas:** sem TLS, sem streaming, gerador em uma só máquina, perfis de uso derivados da configuração (não de logs de produção) e latência medida do ponto de vista do cliente.
- **Próximos passos possíveis (fora desta ADR):** TLS, execução distribuída com soma de relatórios, perfis derivados de logs, geração de cenários de carga a partir de `tests/conformance/scenarios/`.
