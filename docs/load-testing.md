# Teste de carga orientado à política (`vexrs loadtest`)

`vexrs loadtest` responde a duas perguntas que a verificação estática e a suíte de conformidade não respondem:

1. **Capacidade:** quantos usuários simultâneos o serviço aguenta dentro dos critérios de latência e erro?
2. **Segurança sob concorrência:** o isolamento entre tenants, a negação por papel e a idempotência continuam corretos com o gate, os stores e o banco saturados?

A decisão de design está na [ADR 037](adr/037-teste-de-carga-orientado-a-politica.md). Fluxo guiado para agentes de IA: skill [`vexrs-load-test`](../skills/vexrs-load-test/SKILL.md).

## Fluxo em 4 passos

```bash
# 1. Gera loadtest.toml a partir da política (métodos, papéis, escopos, idempotência)
vexrs loadtest init --proto proto

# 2. Complete os TODO (url, contexts) e exporte os tokens
export VEXRS_LT_MEMBRO_TOKEN=...

# 3. Analisa a configuração contra a política e prevê onde o rate limit mascara a medição
vexrs loadtest plan --config loadtest.toml

# 4. Valida as jornadas com 3 usuários e, depois, mede
vexrs loadtest run --config loadtest.toml --smoke
vexrs loadtest run --config loadtest.toml            # relatórios em ./loadtest-report/
```

| Código de saída de `run` | Significado |
|---|---|
| `0` | aprovado (em `staircase`: ao menos um nível passou e não houve violação) |
| `1` | reprovado ou houve violação de segurança |
| `2` | erro de uso ou de configuração (inclui erros da análise prévia) |
| `3` | resultado inválido: o gerador de carga foi o gargalo |

## O que cada resposta significa

Cada passo declara o resultado esperado (`expect`, padrão `Ok`). A resposta é classificada assim:

| Resultado | Quando | Conta como |
|---|---|---|
| `Ok` / `ExpectedDenial` | status igual ao esperado | sucesso |
| `Shed` | `ResourceExhausted` inesperado (o gate de taxa agiu) | erro; relatório atribui ao rate limit, **não à capacidade** |
| `Contention` | `Aborted` inesperado (duplicata de idempotência em andamento) | erro |
| `Unexpected` | qualquer outro status; `200` sem `grpc-status` | erro |
| `Transport` / `Timeout` | falha de conexão / estouro de `request_timeout_ms` | erro |
| **Violação** | negação esperada que voltou `Ok`; recurso de outro tenant respondendo `PermissionDenied` em vez de `NotFound`; replay de `idempotency-key` sem `x-vexrs-idempotent-replay: true` | **reprova o nível, tolerância zero** |

Se o atraso p99 dos usuários virtuais passar de `max_client_lag_ms`, o nível é **inválido**: o cliente virou o gargalo e nada se conclui sobre o servidor. Distribua o gerador ou reduza os usuários por máquina.

## Referência do `loadtest.toml`

```toml
[target]
url = "http://127.0.0.1:50051"   # somente http:// (sem TLS nesta versão)
transport = "grpc"               # grpc (HTTP/2) | grpc-web (HTTP/1.1)
environment = "local"            # local | staging | production
request_timeout_ms = 10000

[safety]
allow_writes = false             # métodos não read_only só rodam com true
max_users = 2000
max_duration_secs = 3600

[proto]                          # ou --proto / --descriptor na linha de comando
dirs = ["proto"]
# descriptor = "descriptor.bin"

[criteria]
p95_ms = 500
p99_ms = 1500
max_error_rate = 0.01            # fração: shed, Aborted, inesperados, transporte e timeout
max_client_lag_ms = 100

[load]
mode = "staircase"               # smoke | hold | staircase
users = 100                      # hold
duration_secs = 60               # hold
steps = [10, 25, 50, 100]        # staircase (estritamente crescente)
step_duration_secs = 60
ramp_secs = 10                   # subida antes de cada nível; não é medida

[[persona]]
name = "membro"
kind = "bearer"                  # bearer | api_key | portal_token | bearer_hs256_test | anonymous
token_env = "VEXRS_LT_MEMBRO_TOKEN"
context = "org_a/ten_a"          # x-vexrs-context: <org>/<tenant> ou <org>/
role = "MEMBER"                  # declarado, usado só na análise prévia
weight = 8                       # fatia dos usuários virtuais

[[journey]]
name = "leitura"
weight = 70
think_ms = [500, 2000]
persona = "membro"               # opcional
[[journey.step]]
method = "pacote.v1.Servico/Metodo"
body = { id = "n-${vu}" }        # JSON canônico do protobuf; ${vu} ${seq} ${uuid} ${env:NOME}
expect = "Ok"                    # Ok | NotFound | PermissionDenied | Unauthenticated | InvalidArgument | FailedPrecondition
idempotency = "none"             # none | unique | replay
```

Opções de `run`: `--smoke`, `--users N` (força `hold`), `--duration S`, `--out DIR`, `--confirm-host HOST`, `--allow-production`, e a origem do contrato (`--proto DIR`, `--descriptor ARQ`, `--protoc CAMINHO`).

## Padrões de cenário

- **Sonda de isolamento:** persona do tenant A com `expect = "NotFound"` sobre o id de um recurso do tenant B. Sob carga, qualquer outra resposta é violação.
- **Negação por papel:** persona `MEMBER` chamando método `ADMIN_ROLE` com `expect = "PermissionDenied"`.
- **Contexto indevido:** usuário que não é membro do tenant enviando o `context` de outro (`expect = "PermissionDenied"`).
- **Idempotência:** `idempotency = "replay"` envia duas vezes a mesma chave e exige o cabeçalho de replay na segunda.
- **Rate limit como cenário:** para medir o limite, use persona anônima ou única e deixe o `Shed` aparecer; para medir capacidade, distribua por personas/tenants até o `plan` parar de avisar.

## Segurança do próprio teste

- Alvo loopback ou de rede privada roda direto. Qualquer outro host exige `environment = "staging"|"production"` **e** `--confirm-host <host>` idêntico ao host; `production` exige também `--allow-production`. É proteção contra acidente, não prova de propriedade.
- Tokens vêm só de variáveis de ambiente e nunca aparecem em relatórios. `bearer_hs256_test` assina JWT de teste e serve apenas para servidores locais/de teste.
- Escritas criam dados reais: use tenants descartáveis.

## Uso em CI

Suba o servidor do projeto em um ambiente descartável e rode o `--smoke` como gate: um resultado verde garante que jornadas, credenciais e expectativas estão corretas (e que nenhuma sonda de isolamento foi violada). Carga alta pertence a um ambiente dedicado.

```bash
vexrs loadtest run --config loadtest.toml --smoke || exit 1
```

## Limitações desta versão

Sem TLS (use `http://` direto ou um proxy local que termine o TLS), sem streaming, gerador em uma só máquina (ajuste `ulimit -n` para muitos usuários), perfis de uso derivados da configuração e não de logs de produção, e latência medida do ponto de vista do cliente.
