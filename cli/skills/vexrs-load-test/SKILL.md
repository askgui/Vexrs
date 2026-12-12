---
name: vexrs-load-test
description: Planejar, executar e interpretar testes de carga com `vexrs loadtest` (init, plan, run), cobrindo personas, jornadas, rate limit da política, isolamento entre tenants e idempotência sob concorrência.
---

# Vexrs: Teste de Carga Orientado à Política (`vexrs loadtest`)

Use esta skill para medir **quantos usuários simultâneos** um serviço Vexrs aguenta dentro de critérios de latência e erro **e** para provar que as garantias de segurança continuam valendo sob concorrência. O verificador é o próprio comando: skills orientam, `vexrs loadtest plan` e `vexrs loadtest run` decidem.

## 1. Modelo mental

- Cada **usuário virtual** é uma *persona* (credencial + `x-vexrs-context`) que percorre *jornadas* (listas de métodos do `.proto`) com pausas de "pensar". O modelo é fechado: N usuários simultâneos, cada um espera a resposta antes da próxima ação.
- Cada resposta é comparada com a **expectativa do passo** (`expect`, padrão `Ok`). O resultado cai em um destes grupos:
  - **sucesso** (`Ok`) ou **negação esperada** (`ExpectedDenial`);
  - **shed**: `ResourceExhausted` inesperado, ou seja, o rate limit da política agiu. **Não mede capacidade.** Conta para a taxa de erro, mas o relatório aponta o rate limit como causa;
  - **erro**: status inesperado, `Aborted`, falha de conexão ou timeout;
  - **violação de segurança** (tolerância zero, sempre reprova o nível): negação esperada que voltou `Ok`; recurso de outro tenant que respondeu `PermissionDenied` em vez de `NotFound`; repetição com a mesma `idempotency-key` sem `x-vexrs-idempotent-replay: true`.
- Se o **gerador** atrasar (atraso p99 acima de `max_client_lag_ms`), o nível fica **INVÁLIDO**: o cliente virou o gargalo e nada pode ser concluído sobre o servidor.

## 2. Fluxo recomendado

1. `vexrs loadtest init --proto proto` gera `loadtest.toml` a partir da política (métodos elegíveis, papéis mínimos, idempotência). Escritas e a sonda de isolamento saem **comentadas**.
2. Complete os `TODO`: `url`, `context` das personas e variáveis de ambiente (`token_env`). **Nunca grave tokens no arquivo.**
3. `vexrs loadtest plan --config loadtest.toml` cruza o arquivo com o `PolicyModel`:
   - erros: método inexistente ou sem política, streaming, superfície `INTERNAL`, `api_key` onde é `DENIED`, papel abaixo de `min_role` sem `expect` de negação, escrita sem `allow_writes`, **identidade no corpo** (`tenant_id`, `organization_id`, `user_id`: o Vexrs deriva isso do contexto);
   - avisos: método idempotente sem `idempotency`, persona sem `context` em escopo `TENANT`/`ORGANIZATION`, limite de descritores do gerador (`ulimit -n`);
   - previsão: taxa por usuário e **a partir de quantos usuários o rate limit (`BY_IP`, `BY_ACTOR`, `BY_TENANT`) passa a mascarar a medição**.
4. `vexrs loadtest run --config loadtest.toml --smoke` (3 usuários, 15 s) valida jornadas e expectativas. Corrija tudo antes de carregar.
5. `vexrs loadtest run --config loadtest.toml` (modo `staircase` por padrão no `init`) mede degraus crescentes e grava `loadtest-report/report.json` e `report.md`.

Saída de `run`: `0` aprovado · `1` reprovado ou violação · `2` erro de uso/configuração · `3` resultado inválido (gerador saturado).

## 3. Escrevendo jornadas

```toml
[[persona]]
name = "membro"
kind = "bearer"            # bearer | api_key | portal_token | bearer_hs256_test | anonymous
token_env = "VEXRS_LT_MEMBRO_TOKEN"
context = "org_a/ten_a"
role = "MEMBER"            # declarado só para a análise prévia

[[journey]]
name = "leitura"
weight = 70
think_ms = [500, 2000]
persona = "membro"          # opcional: restringe a jornada
[[journey.step]]
method = "app.api.conf.v1.ConfService/GetNote"
body = { note_id = "n-${vu}" }   # ${vu} ${seq} ${uuid} ${env:NOME}
```

- **Sonda de isolamento** (a invariante central): persona do tenant A pede um recurso do tenant B e declara `expect = "NotFound"`. Sob carga qualquer outra resposta é violação.
- **Negação por papel**: persona `MEMBER` chamando método `ADMIN_ROLE` com `expect = "PermissionDenied"`.
- **Idempotência**: `idempotency = "unique"` envia chave nova por chamada; `idempotency = "replay"` envia a mesma chave duas vezes e exige o cabeçalho de replay na segunda.
- `bearer_hs256_test` assina um JWT com `secret_env`; use **só** contra servidores de teste/locais.

## 4. Interpretando o relatório

- `validated_users`: maior número de usuários cujo nível (e todos os anteriores) passou em todos os critérios.
- `first_break`: primeiro nível que falhou, método mais suspeito e uma leitura do tipo de falha (rate limit da política, timeouts/conexões, latência sem erros, violação).
- Muitos `shed` ⇒ o limite de taxa da política está medindo, não o servidor. Distribua por mais personas/IPs ou trate o limite como parte do cenário.
- Violação ⇒ trate como defeito de segurança do servidor, nunca como "ruído de carga". Reproduza com `TestApp::sweep` / `prove_isolation` e revise com `vexrs explain`.

## 5. Limites e segurança do próprio teste

- Alvo local ou de rede privada roda direto. Qualquer outro host exige `environment = "staging"|"production"` **e** `--confirm-host <host>` idêntico ao host; `production` exige também `--allow-production`. Isso evita acidentes; não prova propriedade.
- `[safety]` impõe `max_users`, `max_duration_secs` e `allow_writes` (padrão `false`). Métodos que não são `read_only` criam dados reais: use ambiente de teste com tenant descartável.
- Esta versão fala `http://` (h2c para `grpc`, HTTP/1.1 para `grpc-web`), sem TLS e sem streaming.
- Para mais de ~uma centena de milhares de requisições por segundo, ou mais usuários que o `ulimit -n`, distribua o gerador em várias máquinas e some os relatórios.
