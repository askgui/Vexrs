# Vexrs: relatório de prontidão para publicação

> **Base da análise:** o zip `Vexrs-main__1__1.zip` (172 arquivos, ~15,4 mil linhas de Rust, 148 atributos de teste Rust).
> **Como foi feita:** leitura estática do código e da documentação, mais varreduras por `grep`. **Não houve `cargo`, CI nem
> Postgres.** O que o `CHANGELOG.md` diz que foi feito foi conferido por amostragem (itens marcados ✅ abaixo), não item a item.
> **Fora do escopo, a seu pedido:** `crates.io`, Postgres real e navegador. Eles aparecem aqui só como **portões** (o que
> depende deles), não como pendência de agora.
> **Não é aconselhamento jurídico.** Onde há licença, marca ou direito autoral, o texto diz o que verificar, não o que concluir.

---

## 1. Veredito em uma tela

**Ainda não está pronto para publicar pacotes. Está perto de estar pronto para abrir o repositório**, desde que você limpe a
documentação, preencha os metadados e feche duas fragilidades de robustez que achei (§5).

| Pergunta | Resposta curta |
|---|---|
| Preciso me cadastrar em algo? | **Sim.** GitHub (repo público), `crates.io` (login via GitHub), `npm` (organização `@vexrs`). Veja §3 |
| Falta organizar o código? | **Sim**, principalmente **metadados de pacote** e **referências internas** (`ADR-NNN`, `§N`) nos comentários. Veja §4 e §8 |
| Falta infraestrutura/lógica? | Falta o que você já listou (cripto de terceiros, Postgres, navegador, MSRV), **mais** limites de memória nos *stores* e tratamento de *mutex envenenado* (§5) |
| Há vulnerabilidade crítica? | **Nenhuma crítica nova.** Achei 2 de gravidade média/alta para internet pública (S1, S2) e as 3 que você já conhece (cripto própria, RLS não testado, e2e em processo) |
| ADRs devem ser públicos? | **Sim, os de decisão de produto.** O que sobra no bastidor é outra coisa. Veja §7 |

### 1.1 Progresso desde a última análise

| Item do `HARDENING.md` | Estado | Como conferi |
|---|---|---|
| **E1** falha aberta em `vexrs-build` | ✅ corrigido | `UnresolvedRequestType` existe e tem teste; a linha do lookup mudou |
| **E2** `Debug` vazando chave | ✅ corrigido | `SecretBytes` com `[REDACTED; N bytes]`, `Drop`, `JobKeyRing` sem `Clone`/`Debug` derivados |
| **E3** CORS `Any` | ✅ corrigido | `VEXRS_ALLOWED_ORIGINS`, padrão nega tudo, teste no e2e |
| **H1.4** replay | ✅ presente | `ReplayGuard`, `InMemoryReplayGuard`, `job_id` |
| **H1.5** limites | ✅ presente | `MAX_ENVELOPE_LEN = 2048` e demais, conforme `CHANGELOG` |
| **H2.2** matriz de fixtures | ✅ presente | 17 `.proto` em `crates/vexrs-build/tests/fixtures/` + `matrix.rs` (25 testes no crate) |
| **H5** higiene | ✅ parcial | `deny.toml`, `dependabot.yml`, matriz de SO no CI, `.gitattributes`, template de PR |
| **H1.2** trocar cripto manual | ⏳ **pendente** | `sha256`, `hmac_sha256`, `constant_time_eq` ainda estão em `job.rs` (a `SECURITY.md` avisa) |
| **H5.1** medir MSRV | ⏳ pendente | `docs/msrv.md` diz "não verificado" (honesto) |
| **H3** RLS real / **H4** navegador | ⏳ pendente (seu plano: deixar por último) | — |

O agent seguiu o plano com disciplina e, mais importante, **manteve a honestidade documental** (`SECURITY.md`, `msrv.md`).
Isso é raro e vale preservar.

---

## 2. Duas decisões diferentes (não misture)

| Decisão | O que é | Quando eu faria |
|---|---|---|
| **A. Tornar o repositório público** | Código e docs visíveis no GitHub, com avisos de pré-lançamento | Depois das Fases 0 a 2 do §10 (limpeza + metadados + robustez), **sem esperar** os itens externos |
| **B. Publicar pacotes** (`crates.io`, `npm`) | Qualquer pessoa pode `cargo add vexrs-...` | Depois da Fase 3 (cripto, MSRV, RLS, e2e) |

Por que separar: abrir o repositório cedo traz feedback e contribuições; publicar pacotes cria **compromisso**
(uma versão publicada no `crates.io` **não pode ser apagada**, só *yanked*). Você pode estar público sem estar publicado.

**Cuidado ao abrir:** o `JobContext` (cripto própria) e o `examples/notes` (tokens estáticos de demonstração) já têm aviso na
`SECURITY.md`. Se quiser reduzir risco de alguém usar mal, deixe o crate `vexrs-outbox` fora do primeiro anúncio
(§10, Fase 4).

---

## 3. Cadastros e contas

| Onde | Para quê | O que fazer | Observação |
|---|---|---|---|
| **GitHub** (organização ou usuário) | Repositório público | Criar org `vexrs` (se livre) ou usar sua conta; ativar 2FA | Prefira **organização**: facilita adicionar mantenedores depois (bus factor) |
| **GitHub, configurações do repo** | Segurança e processo | Ativar *private vulnerability reporting* (Security Advisories), Dependabot alerts, *secret scanning*, **branch protection** na `main` (exigir CI e DCO), `CODEOWNERS` | A `SECURITY.md` já manda reportar por *Security Advisories*: **isso só funciona se estiver ativado** |
| **crates.io** | Publicar os crates Rust | Login com GitHub, **e-mail verificado**, gerar *API token* (escopo mínimo), 2FA no GitHub | Não há *namespaces*: nomes são "primeiro a chegar". Reserve **todos** os nomes (§4.3) |
| **npm** | `@vexrs/client`, `@vexrs/react` | Criar a **organização** `@vexrs` (gratuita para pacotes públicos), 2FA obrigatório para publicar | O *scope* precisa estar livre |
| **docs.rs** | Documentação Rust | Nada: é automático após publicar | Garanta que `cargo doc --no-deps` passe (o CI já roda) |
| **Domínio** (opcional) | Site/documentação | Registrar `vexrs.dev`/`.rs`/similar, se quiser | Não é pré-requisito |
| **Marca** | Evitar conflito de nome | Pesquisar "Vexrs" em registros de marca (no Brasil, INPI; também USPTO/EUIPO) | Não consegui confirmar disponibilidade: minha busca só devolveu crates parecidos (`vex`, `vexcore`), o que **não** prova que `vexrs` esteja livre |

### 3.1 Checagem de nomes (faça **antes** de qualquer outra coisa)
- [ ] `https://crates.io/crates/vexrs`, `vexrs-core`, `vexrs-policy`, `vexrs-errors`, `vexrs-errors-derive`, `vexrs-build`,
      `vexrs-server`, `vexrs-testing`, `vexrs-outbox`, `vexrs-store`, `vexrs-cli`
- [ ] `https://www.npmjs.com/org/vexrs`
- [ ] `https://github.com/vexrs`
- [ ] Domínio de interesse
- Se o nome estiver ocupado, **mude agora**: depois de publicar, trocar é caro.

### 3.2 Segredos de publicação
- Tokens do `crates.io` e do `npm` ficam em **GitHub Actions Secrets**, nunca no repositório.
- Se o `crates.io` oferecer *trusted publishing* (OIDC) na sua data, prefira-o a token de longa duração; no `npm`,
  publique com `--provenance` a partir do GitHub Actions. (Confirme a disponibilidade na documentação atual de cada um.)

### 3.3 Histórico do Git
O zip veio **sem `.git`**, então não analisei o histórico. Antes de abrir:
- [ ] Rodar `gitleaks detect` (ou `trufflehog`) em **todo** o histórico.
- [ ] Procurar nomes, caminhos e termos de qualquer projeto privado de origem.
- [ ] Se o histórico inicial contiver algo que você não quer público, considere publicar com **histórico novo**
      (um commit inicial limpo) em vez de reescrever o antigo.
- Na árvore atual, **não** encontrei: segredos literais, `.env`, chaves `.pem`, e-mails pessoais, caminhos de máquina,
  nem menção ao projeto de origem.

---

## 4. Código e metadados dos pacotes

### 4.1 Rust (`crates.io`)

**Hoje:** `publish = false`, versão `0.0.1`, `license = "MIT OR Apache-2.0"` ✅. **Faltam:**

| Item | Situação | Ação |
|---|---|---|
| `repository`, `homepage`, `documentation` | **ausentes** em todos os crates | Adicionar em `[workspace.package]` e herdar com `.workspace = true` |
| `keywords` (máx. 5) e `categories` | ausentes | Ex.: `grpc`, `authorization`, `protobuf`, `multi-tenant`, `security`; categorias válidas do `crates.io` |
| `readme` por crate | ausente | README curto em cada crate (ou `readme = "../../README.md"` com ressalvas) |
| **Versão nas dependências por caminho** | `vexrs-core = { path = "crates/vexrs-core" }` **sem `version`** | O `crates.io` **exige** `version` ao lado do `path`. Ajustar em `[workspace.dependencies]` |
| **Descrições** | em português, e 3 delas citam `spec §…`/`ADR-020` | Reescrever em **inglês**, autocontidas (ver §8) |
| `exclude`/`include` | ausentes | Excluir `tests/fixtures` grandes, `benches` e arquivos de CI do pacote |
| `rust-version` | `1.75` **não medido** | Medir (H5.1) e corrigir antes de publicar |
| Crate `examples/notes/server` | no workspace | Manter `publish = false` **para sempre** (é exemplo, usa tokens estáticos) |
| Crate `vexrs-errors-derive` | `proc-macro` | Publicar **antes** de `vexrs-errors` |

**Ordem de publicação** (dependências primeiro; espere o índice atualizar entre uma e outra):

```
1. vexrs-core
2. vexrs-policy
3. vexrs-errors-derive
4. vexrs-errors
5. vexrs-build        (precisa de protoc no ambiente de quem usa)
6. vexrs-server
7. vexrs-testing
8. vexrs-outbox       (segurar até H1.2)
9. vexrs-store        (segurar até H3)
10. vexrs-cli
```

(Versões recentes do `cargo` aceitam `cargo publish --workspace`, que calcula a ordem; confirme com a sua versão.)

**Validação antes de publicar:** `cargo package --list -p <crate>` e `cargo publish --dry-run -p <crate>` para cada um.

### 4.2 TypeScript (`npm`)

`packages/client` e `packages/react` estão `"private": true` e sem `repository`, `files`, `publishConfig`, `keywords`.
- [ ] `"files": ["dist"]`, `"repository"`, `"homepage"`, `"bugs"`, `"keywords"`.
- [ ] `"publishConfig": { "access": "public" }` e `"prepublishOnly": "pnpm build"`.
- [ ] Remover `"private": true` **somente no commit de lançamento**.
- [ ] `@vexrs/react` depende de `"@vexrs/client": "workspace:*"`: o `pnpm publish` troca isso pela versão real; confirme com `pnpm pack`.
- [ ] Testar a instalação num projeto vazio (`pnpm add ./vexrs-client-0.1.0.tgz`) antes de publicar.

### 4.3 Reserva de nomes
Como o `crates.io` não tem *namespaces*, alguém pode registrar `vexrs-core` antes de você. Quando os nomes estiverem
confirmados e você for lançar a `0.1.0`, publique todos de uma vez (§10, Fase 4).

---

## 5. Segurança: o que ainda pesa

Gravidade para **uso em internet pública**.

### 5.1 Achados novos (desta leitura)

| ID | Achado | Onde | Gravidade | Correção |
|---|---|---|---|---|
| **S1** | **Stores em memória sem limite de tamanho.** `IdempotencyStore`, `RateLimiter` e `RoleCache` têm TTL, mas **não encontrei limite de entradas nem evicção**. Um atacante que varie chaves de idempotência, IPs ou identidades pode crescer a memória até derrubar o processo | `vexrs-server/src/{idempotency,rate_limit,role_cache}.rs` | **Média a alta** | Capacidade máxima + evicção (LRU ou por expiração), teste que insere N+1 entradas; ou documentar "somente desenvolvimento" até existir o backend compartilhado (ADR-007) |
| **S2** | **Mutex envenenado causa pânico em cascata.** ~22 chamadas `lock().unwrap()`/`expect()` em código de produção (`outbox` 6, `server` 12, `store` 4; `testing` tem 6 mas é harness). Se um *thread* entrar em pânico segurando o lock, **todas** as requisições seguintes que tocam aquele lock entram em pânico: vira negação de serviço | idem + `vexrs-outbox/src/lib.rs`, `vexrs-store/src/lib.rs` | **Média a alta** | Tratar o envenenamento (`unwrap_or_else(\|e\| e.into_inner())` quando o estado é seguro, ou devolver `Status::internal` falhando fechado), ou usar `parking_lot` (sem envenenamento). Teste forçando o pânico |
| **S3** | `SECURITY.md` sem **contato real** (e-mail) e depende de *Security Advisories* ainda não ativado | `SECURITY.md` | Média (processo) | Criar e-mail dedicado, ativar o recurso, definir prazo de resposta (ex.: confirmar em 72 h) |
| **S4** | Stores só em memória ⇒ **não funcionam com mais de uma instância**: o rate limit e a idempotência ficam por processo | `vexrs-server` | Média (arquitetura) | Documentar em "Limitações conhecidas" (§10, commit 23); backend compartilhado vem com ADR-007 |
| **S5** | `expect()`/`unwrap()` residuais em produção fora de lock (`telemetry`, `events`, `build`, `core/state`, `core/ids`, `cli/scaffold`) | ver lista | Baixa a média | Auditar um a um: converter em erro ou documentar a invariante que torna impossível |

### 5.2 Já conhecidos (seu plano)

| ID | Item | Bloqueia |
|---|---|---|
| H1.2 | `sha256`/`hmac_sha256`/`constant_time_eq` próprios em `job.rs` (os vetores de teste ajudam, mas não substituem uso de crates auditados) | **Publicar `vexrs-outbox`** |
| H3 | RLS nunca executado em Postgres real; `SET LOCAL` por interpolação ainda em uso no adaptador de memória | **Publicar `vexrs-store`** |
| H4 | e2e em processo e por TCP; falta navegador real | Anúncio de "funciona com React" |
| H5.1 | MSRV declarado `1.75` **sem medição** | **Qualquer publicação** (versão errada quebra quem usa) |

### 5.3 O que está bem (verificado)

- Falha fechada: tipo não resolvido, método sem política, `UNSPECIFIED`, origem CORS não listada, credenciais múltiplas.
- Nenhum segredo literal nem arquivos sensíveis na árvore; `unsafe_code = "forbid"` no workspace.
- `Cargo.lock` e `pnpm-lock.yaml` versionados; CI com `--locked`, `cargo-deny`, `lychee`, DCO e matriz de SO.
- Erro público sem detalhe interno; `x-vexrs-source-details-bin` removido.

### 5.4 Ainda **não verificado** por ninguém (inclusive por mim)
- `cargo deny check` e `cargo audit` **nunca rodaram** neste material (não houve rede nem toolchain). Rode antes de abrir.
- O CI nunca rodou no GitHub: **o primeiro push pode revelar falhas** (Windows/macOS, `lychee`, `buf`). Reserve tempo.
- Uma **revisão de segurança externa** do `gate.rs` (maior arquivo, onde mora a decisão de acesso) ainda não aconteceu.

---

## 6. Itens externos (seu plano: deixar por último)

Fica registrado só o que cada um **desbloqueia**:

| Item | Desbloqueia |
|---|---|
| Acesso ao `crates.io` + H1.2 (RustCrypto) | `vexrs-outbox` publicável |
| `rustup toolchain install 1.75` + `cargo +1.75 check --locked` (H5.1) | Qualquer publicação (valor de `rust-version`) |
| Postgres (Docker) + H3 | `vexrs-store` publicável; afirmação "isolamento até o banco" |
| `buf` instalado + app web + Playwright (H4) | Afirmação "funciona do navegador"; `buf lint` no CI |
| `cargo deny`/`audit` rodando | Abrir o repositório com confiança |

---

## 7. ADRs: por que publicar, e o que fica no bastidor

### 7.1 Sua dúvida, direto
> "ADRs não seriam estratégia interna de engenharia? Por que publicar?"

**Para este projeto, publicar os ADRs de decisão de produto é uma vantagem, não uma fraqueza.** O raciocínio:

1. **O que é um ADR.** Um registro curto de *uma decisão* e *por quê*. Não é estratégia comercial nem segredo de método:
   é o "porquê" que o código sozinho não conta. A prática foi popularizada por Michael Nygard (2011) e hoje é comum em equipes
   de engenharia. Culturas de projetos grandes têm equivalentes públicos (Rust RFCs, Python PEPs, Kubernetes KEPs).
2. **Vocês vendem confiança, não só código.** O Vexrs é um framework de **segurança**. Quem vai adotá-lo (e quem vai
   auditá-lo) pergunta: *"por que a política mora no `.proto`?"*, *"por que `NotFound` em vez de `PermissionDenied`?"*,
   *"por que HMAC e não assinatura assimétrica?"*. O ADR responde antes de a pergunta virar issue. Para segurança,
   decisões **explicadas e revisáveis** valem mais do que decisões escondidas.
3. **Poupa o seu tempo.** Sem ADR, cada contribuidor reabre a discussão de decisões já tomadas. Com ADR, você aponta o link.
4. **Poucos projetos fazem?** Menos do que deveriam, mas mais do que parece, e para um projeto novo e desconhecido isso **é
   diferencial**: sinaliza disciplina. O risco real não é publicar, é publicar **mal** (veja 7.2).

### 7.2 O que **não** deve ir para o público (esse é o bastidor de verdade)

| Item | Por quê | O que fazer |
|---|---|---|
| `docs/FIRST-TASKS.md` | Roteiro de construção por "Dias", com tom de processo interno | Converter em **issues/milestones** do GitHub e remover do repositório (ou mover para `docs/dev/`) |
| `docs/HARDENING.md` | Plano de trabalho para quem desenvolve | Mesmo caminho: vira milestone "v0.1 preview" com issues linkadas; arquivo some ou fica como `docs/roadmap.md` resumido |
| `docs/SPEC.md` | "Especificação original v0.4-draft (histórica)", **duplica** o Whitepaper, ~1,4 mil linhas | Remover da `main` (o histórico está no Git) ou `docs/archive/`. Hoje ~110 comentários no código apontam para `§N` dela: precisam ser reescritos antes |
| `CLAUDE.md` | Instruções para um agente de código | Pode ficar, mas **enxuto**, e sem a seção "Estado atual" (duplica o README e envelhece). Muitos projetos têm `AGENTS.md`/`CLAUDE.md`; não é problema, desde que não seja o centro do repositório |
| ADRs com status `proposta` e tom de conversa interna | Ruído | Manter só o necessário; cada ADR com **Status** e **Data** claros |
| `.vscode/` | Preferência pessoal | Remover (ou manter só `extensions.json`) |

### 7.3 O que **fica** (e como apresentar)

| Item | Ajuste |
|---|---|
| `docs/adr/` | Manter. Em `docs/adr/README.md`, **um parágrafo** explicando o que é ADR para quem não conhece, e ordenar por tema. Traduzir **títulos** para inglês, ou adotar inglês nos ADRs novos |
| `docs/spec/*` (wire protocol, jobcontext, rls) | Manter: são **especificações normativas** para quem implementa clientes/servidores |
| `docs/Whitepaper*.md` | Manter, mas **renomear e fatiar** (`docs/architecture/`: conceitos, referência de política, servidor, cliente, modelo de segurança). 1,4 mil linhas × 2 idiomas é difícil de manter coerente |
| `skills/` | É **recurso do produto** (para quem usa o Vexrs com agentes). Manter, marcado como **experimental**, com teste de que as instruções batem com o CLI atual |
| `CONVENTIONS.md` | Manter (vira guia de contribuição e de uso) |

### 7.4 Regra prática para o código
**Siglas internas não devem aparecer em comentários de API pública nem em descrições de pacote.** Hoje há **39 `ADR-NNN`** e
**110 `§N`** em 36 arquivos `.rs`, e 3 descrições de `Cargo.toml` com `spec §…`. Para quem chega de fora, isso soa como código
que só faz sentido para quem o escreveu. Veja §8.

---

## 8. Higiene de comentários e documentação do código

### 8.1 O problema
Exemplo (de `Cargo.toml`): `"Isolamento opt-in na persistência via TenantScope e Postgres RLS (spec §7.11, ADR-020)"`.
Um leitor externo não tem como resolver `§7.11` (e a spec está marcada como histórica).

### 8.2 A regra
- **Descrição de pacote e primeira linha de `///`:** frase autocontida em inglês, sem sigla interna.
- **Corpo da documentação:** explicar a regra em palavras; **depois**, se ajudar, um link: `See [ADR 0020](…)`.
- **`§N`:** remover. Substituir pelo nome da regra ("invariant I7") ou por link para a página certa.
- **Comentários `//` explicando decisão:** manter o **porquê** em uma frase; o ADR fica como link opcional.

### 8.3 Como fazer sem risco (em commits pequenos)
1. Listar ocorrências: `grep -rnE "ADR-[0-9]+|§[0-9]" crates cli examples --include=*.rs`.
2. Um commit por crate, começando pelos menores (`core`, `policy`, `errors`).
3. Cada commit: só texto de comentário/documentação; `cargo test` e `cargo doc` devem passar sem mudança.
4. Ao final, um teste de CI barato: falhar se `grep` encontrar `ADR-[0-9]` ou `§[0-9]` em doc comments (`///`, `//!`).

---

## 9. Comunidade e governança

| Item | Estado | Ação |
|---|---|---|
| `LICENSE-MIT` / `LICENSE-APACHE` | ✅ | Conferir o texto do copyright ("Vexrs contributors") com o que você quer |
| `CONTRIBUTING.md` + DCO no CI | ✅ | Acrescentar política sobre **código gerado por IA** (veja abaixo) |
| `SECURITY.md` | ⚠️ sem contato real | S3 |
| `CHANGELOG.md` | ✅ | Manter o formato (Keep a Changelog); fechar `[Unreleased]` no lançamento |
| `CODE_OF_CONDUCT.md` | ❌ ausente | Adotar o Contributor Covenant (com contato real) |
| Templates de *issue* | ❌ ausentes | `bug`, `feature` e um que **redireciona** vulnerabilidades para a `SECURITY.md` |
| `CODEOWNERS` | ❌ | Mesmo com 1 mantenedor, serve de base para exigir revisão |
| `GOVERNANCE.md` | ❌ | 1 página: quem decide, como entra um mantenedor, como ADRs são aprovados |
| README | ⚠️ | PT-BR como principal limita alcance. Recomendo **inglês primeiro** (PT-BR como segunda opção). Hoje o README tem uma tabela interna longa de "O que existe" que envelhece rápido: encurtar e apontar para o CHANGELOG |
| Repositório no GitHub | ❌ | Descrição, *topics* (`rust`, `grpc`, `protobuf`, `authorization`, `typescript`), *social preview* |

### Sobre código escrito com ajuda de IA
Boa parte deste código foi produzida com um agente. Três cuidados, sem alarme:
1. **Entenda e revise** o que publica: você assina o DCO afirmando que tem o direito de contribuir com aquilo.
2. O enquadramento jurídico de **código gerado por IA** (autoria, direito autoral, licenças de trechos reproduzidos) varia
   por país e **ainda está em evolução**. Se isso importa para você ou para uma empresa, consulte um advogado.
3. Registre no `CONTRIBUTING.md` uma regra simples: contribuições assistidas por IA são aceitas desde que o autor as tenha
   revisado e possa certificar o DCO.

Também confirme que **nenhum trecho veio de código de empregador ou de projeto privado**. Na varredura da árvore atual não
achei sinais disso, mas só você sabe a história.

---

## 10. Plano em commits pequenos (marcha lenta)

Cada linha é **um commit** (ou um PR pequeno), com `Signed-off-by`. Em cada fase, o CI deve ficar verde antes de seguir.

### Fase 0: o repositório (sem tocar na lógica)
| # | Commit | Critério |
|---|---|---|
| 1 | `chore: remover .vscode` (ou manter só extensions.json) | árvore limpa |
| 2 | `docs: CODE_OF_CONDUCT.md` | contato real preenchido |
| 3 | `chore(github): ISSUE_TEMPLATE e CODEOWNERS` | templates aparecem no GitHub |
| 4 | `docs(security): contato real e prazo de resposta` | e-mail existe e recebe |
| 5 | `docs: README em inglês como principal; PT-BR em README.pt-BR.md` | links ok no `lychee` |
| 6 | `docs: encurtar README; mover tabela de status para o CHANGELOG` | README cabe em 2 telas |
| 7 | `docs: mover FIRST-TASKS e HARDENING para issues/milestone` | issues criadas, arquivos removidos |
| 8 | `docs: arquivar SPEC.md` (depois da Fase 1, item 12) | sem links quebrados |
| 9 | `docs(adr): parágrafo explicativo e índice por tema` | README dos ADRs claro |
| 10 | `docs: fatiar Whitepaper em docs/architecture/*` | cada página < ~300 linhas |

### Fase 1: metadados e referências internas
| # | Commit | Critério |
|---|---|---|
| 11 | `chore(cargo): repository, homepage, documentation, keywords, categories` | `cargo metadata` mostra os campos |
| 12 | `docs(rust): trocar ADR-NNN/§N em doc comments` (**um commit por crate**) | `cargo doc` e testes sem mudança |
| 13 | `chore(cargo): descrições em inglês, sem referência interna` | 10 descrições |
| 14 | `chore(cargo): version nas dependências por caminho` | `cargo package -p vexrs-core` passa |
| 15 | `chore(cargo): include/exclude por crate` | `cargo package --list` limpo |
| 16 | `docs: README por crate` | cada crate tem página útil no docs.rs |
| 17 | `chore(npm): files, repository, publishConfig, keywords` | `pnpm pack` gera `.tgz` correto |
| 18 | `ci: cargo publish --dry-run e npm pack --dry-run` | job verde, **sem publicar** |
| 19 | `ci: grep proíbe ADR-N e §N em doc comments` | job falha se reaparecer |

### Fase 2: robustez offline (S1, S2, S5)
| # | Commit | Critério |
|---|---|---|
| 20 | `test(server): teste que força envenenamento de mutex` (falha primeiro) | falha hoje |
| 21 | `fix(server): tratar mutex envenenado nos stores` | teste do 20 passa |
| 22 | `fix(outbox,store): idem` | testes passam |
| 23 | `test(server): N+1 entradas em idempotência/rate/role cache` (falha primeiro) | falha hoje |
| 24 | `feat(server): capacidade máxima e evicção nos stores em memória` | teste do 23 passa; memória limitada |
| 25 | `refactor: auditar expect()/unwrap() restantes em produção` | lista fechada, cada um justificado |
| 26 | `docs: "Limitações conhecidas" (instância única, stores em memória)` | linkado do README |

### Fase 3: externos (quando você decidir)
| # | Commit | Critério |
|---|---|---|
| 27 | H5.1 medir MSRV e ajustar `rust-version` | `cargo +<versão> check --locked` passa |
| 28 | H1.2 trocar cripto por RustCrypto (com teste diferencial) | `grep` sem funções manuais |
| 29 | `cargo deny check` e `cargo audit` limpos | CI verde |
| 30 | H3 Postgres real e H4 navegador | conforme `HARDENING.md` |

### Fase 4: lançamento
| # | Passo | Critério |
|---|---|---|
| 31 | Checar/ reservar nomes (§3.1) | todos livres |
| 32 | `gitleaks` no histórico completo | zero achados |
| 33 | Tornar o repositório **público** (decisão A) | CI roda no GitHub |
| 34 | `0.1.0-rc.1` em tag; revisão de segurança externa do `gate.rs` | feedback tratado |
| 35 | `cargo publish` na ordem do §4.1 (começando pelo núcleo; `outbox`/`store` só se liberados) | páginas no docs.rs |
| 36 | `npm publish` de `@vexrs/client` e `@vexrs/react` | instalação em projeto limpo |
| 37 | Release notes + anúncio | só depois de tudo acima |

**Primeiro lançamento sugerido (`0.1.0`, "preview"):** `core`, `policy`, `errors-derive`, `errors`, `build`, `server`, `testing`, `cli`
+ `@vexrs/client`/`react`. **Fica para depois:** `outbox` (H1.2) e `store` (H3).

---

## 11. Gates finais (go / no-go)

**Abrir o repositório (decisão A):**
- [ ] Nomes verificados e marca consultada
- [ ] Histórico do Git varrido (`gitleaks`)
- [ ] Fases 0 a 2 concluídas; CI verde **no GitHub** nos três sistemas
- [ ] `SECURITY.md` com contato real e Security Advisories ativos
- [ ] `CODE_OF_CONDUCT`, templates e `CODEOWNERS` presentes
- [ ] README (EN) honesto sobre o estágio

**Publicar pacotes (decisão B):**
- [ ] MSRV medido e testado em CI
- [ ] `cargo deny` e `cargo audit` limpos
- [ ] `cargo publish --dry-run` verde para todos os crates do lote
- [ ] Para `vexrs-outbox`: H1.2 concluído
- [ ] Para `vexrs-store`: H3 concluído com Postgres real no CI
- [ ] Chamada real por navegador funcionando (H4) **antes** de afirmar suporte a React
- [ ] Um segundo projeto de prova, diferente de `notes`, usando o framework
- [ ] Revisão externa de segurança do `gate.rs`

---

## 12. Limites desta análise

- **Não executei nada:** nem `cargo test`, nem `clippy`, nem `deny`. O número "148" é contagem de atributos de teste, não de testes
  que passam.
- **Conferi por amostragem** os itens do `CHANGELOG`; os marcados ✅ foram vistos no código, os demais estão no texto do changelog.
- **Não vi o histórico do Git** nem as configurações do repositório remoto.
- **Disponibilidade de nome** (crates.io, npm, GitHub, marca): **não verificada**. Faça você mesmo, hoje.
- Detalhes de plataforma (`cargo publish --workspace`, *trusted publishing*, regras do `npm`) mudam: confirme na documentação
  vigente antes de agir.
- Considerações sobre IA e direito autoral são orientativas, não jurídicas.
