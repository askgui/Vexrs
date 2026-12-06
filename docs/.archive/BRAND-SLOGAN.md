# Slogan do Vexrs: *Verified EXposure Rules for Services*

> **Para quem é:** quem vai inserir o slogan no repositório, aos poucos e em commits pequenos.
> **Onde colocar:** `docs/BRAND.md`.
> **Base:** leitura do repositório atual (`cli/src/main.rs`, `cli/src/scaffold.rs`, `Cargo.toml` dos crates, `README*.md`,
> `proto/`, `examples/notes/server/src/main.rs`). Os trechos de código **não foram compilados** aqui; rode
> `cargo test --workspace` a cada commit.

---

## 1. A frase oficial

```
Verified EXposure Rules for Services
```

- **Grafia exata:** `Verified EXposure Rules for Services`. O **EX** em maiúsculas é proposital: ele destaca as letras do nome.
- **Sigla:** **V**erified · **EX**posure · **R**ules · **S**ervices → **V-EX-R-S** → *Vexrs*.
- **Idioma:** sempre em inglês, **inclusive nos textos em português**. A sigla só fecha em inglês
  (a tradução "Regras de Exposição Verificadas para Serviços" não soletra o nome).
- **Glosa em português** (usar entre parênteses, nunca no lugar da frase): *regras de exposição verificadas para serviços*.

### 1.1 Variações permitidas

| Uso | Texto |
|---|---|
| Slogan (completo) | `Verified EXposure Rules for Services` |
| Linha de apresentação (EN) | `Verified EXposure Rules for Services: Rust + TypeScript, where an incomplete access policy means the build or the server refuses to start.` |
| Linha de apresentação (PT) | `**Verified EXposure Rules for Services** (regras de exposição verificadas para serviços): política de acesso declarada no contrato, e o build ou o servidor recusa subir se ela estiver incompleta.` |
| Rodapé curto | `Part of Vexrs, Verified EXposure Rules for Services.` |
| Só a sigla | `Vexrs` |

---

## 2. Por que a frase encaixa no que o código já faz

| Palavra | O que ela é, no código |
|---|---|
| **Verified** | Invariantes I1 a I13 (`vexrs-policy`), recusa no build (`vexrs-build`) e no boot (`Vexrs::builder().build()`), teste de varredura e de isolamento (`vexrs-testing`) |
| **EXposure** | O que cada RPC expõe e a quem: `auth`, `min_role`, `scope`, `api_key`, `rate`, `idempotent` |
| **Rules** | `ServicePolicy`, `MethodPolicy` e `FieldPolicy`, declaradas no `.proto` |
| **Services** | Serviços gRPC (`NotesService` etc.) |

### 2.1 Duas ressalvas de honestidade (importantes)

1. **"Verified" não é "formalmente provado".** Aqui significa **verificado automaticamente** no build, no boot e nos testes.
   O que depende de dados (ex.: "esta fatura é deste tenant?") só se sabe em execução (`Whitepaper` §12.3). Use esta frase em
   um lugar de destaque (README, abaixo do slogan):

   > *"Verified" means checked automatically at build, boot and test time. It is not a formal proof.*

2. **"Rules" versus "policy".** O código e a spec usam "política" (`MethodPolicy`). O slogan usa "rules". Para não confundir,
   adicione ao glossário (§7.3): *exposure rule = a política declarada para um serviço, método ou campo*. **Não renomeie tipos
   no código** por causa do slogan.

---

## 3. Onde usar e onde **não** usar

### 3.1 Usar (identidade e momentos oportunos)
- Primeira tela do projeto: README, descrição do repositório, descrição dos pacotes.
- Quando o usuário **pergunta quem você é**: `vexrs --help`, `vexrs --version`.
- Quando ele **começa** algo: `vexrs new app`, arquivos gerados, primeira linha do `.proto` de política.
- Quando o sistema **prova algo**: o servidor de exemplo logando que as regras foram verificadas ao subir.
- Em lançamentos: título de *release*, preview social.

### 3.2 **Não** usar
| Lugar | Por quê |
|---|---|
| Mensagens de erro e de violação (`format_violations`) | São lidas por pessoas e por CI; ruído atrapalha e pode quebrar *parsing* |
| Headers e protocolo de fio | O protocolo é independente de marca e não deve mudar por causa de slogan |
| Logs por requisição | Volume e ruído |
| Cabeçalho em **todo** arquivo `.rs` (estilo licença) | Vira poluição e diverge com o tempo |
| Nomes de teste, tipos, funções, variáveis | Slogan é texto, não identificador |
| Mensagens de `PermissionDenied`/`NotFound` ao cliente | Não vazar nada além do necessário |

**Regra de bolso:** o slogan aparece onde alguém **conhece ou começa** o Vexrs, nunca onde alguém **depura** o Vexrs.

---

## 4. Mapa de inserção

Prioridade: **P0** = faz primeiro (identidade) · **P1** = em seguida · **P2** = opcional.

| # | Local | Arquivo | P | Risco para testes |
|---|---|---|---|---|
| 1 | Constante única `TAGLINE` | `crates/vexrs-core/src/lib.rs` | P0 | nenhum |
| 2 | README (EN e PT) | `README.md`, `README.en.md` | P0 | nenhum |
| 3 | Descrição do repositório e *topics* | GitHub (configurações) | P0 | nenhum |
| 4 | Descrição dos pacotes Rust (`core`, `policy`, `cli`) | `Cargo.toml` de cada crate | P0 | nenhum |
| 5 | `vexrs --help` e `vexrs --version` | `cli/src/main.rs` | P0 | baixo |
| 6 | Descrição dos pacotes npm | `package.json` (client, react, raiz) | P1 | nenhum |
| 7 | Primeira linha do `.proto` de política | `proto/vexrs/policy/v1/policy.proto` | P1 | nenhum |
| 8 | Arquivos gerados por `vexrs new` | `cli/src/scaffold.rs` | P1 | baixo |
| 9 | Log de subida do exemplo | `examples/notes/server/src/main.rs` | P1 | nenhum |
| 10 | Documentação de crate (`//!`) do `vexrs-core` | `crates/vexrs-core/src/lib.rs` | P1 | nenhum |
| 11 | Título do Whitepaper/arquitetura e QUICKSTART | `docs/` | P1 | nenhum |
| 12 | Glossário ("exposure rule") | `docs/Whitepaper*.md` | P1 | nenhum |
| 13 | `vexrs doctor` (cabeçalho) | `cli/src/main.rs` | P2 | baixo (`contains("vexrs doctor:")`) |
| 14 | Mensagem de sucesso do `vexrs check` | `cli/src/main.rs` | P2 | nenhum teste depende dela |
| 15 | Título de *release* e preview social | GitHub | P2 | nenhum |

---

## 5. Alterações exatas

### 5.1 Constante única (P0)
**Uma só fonte da verdade**, para o slogan não divergir entre CLI, exemplo e scaffold.

`crates/vexrs-core/src/lib.rs`, logo depois das declarações `pub mod ...`:

```rust
/// Official tagline: what the acronym V-EX-R-S stands for.
///
/// "Verified" means checked automatically at build, boot and test time; it is not a formal proof.
pub const TAGLINE: &str = "Verified EXposure Rules for Services";
```

Teste, no mesmo arquivo (`#[cfg(test)]`):

```rust
#[cfg(test)]
mod tagline_tests {
    use super::TAGLINE;

    #[test]
    fn tagline_is_the_official_phrase() {
        assert_eq!(TAGLINE, "Verified EXposure Rules for Services");
    }
}
```

### 5.2 CLI: `--help`, `--version`, banner (P0)

**1) Dependência.** `cli/Cargo.toml` ainda **não** depende de `vexrs-core`. Acrescentar:

```toml
[dependencies]
vexrs-core.workspace = true
```

**2) Banner com a versão real do pacote** (hoje o `HELP` tem `vexrs (v0.0.1)` escrito à mão, que vai desatualizar).
Em `cli/src/main.rs`:

```rust
fn banner() -> String {
    format!("vexrs {} · {}", env!("CARGO_PKG_VERSION"), vexrs_core::TAGLINE)
}
```

**3) Tirar a primeira linha do `HELP`** (`vexrs (v0.0.1)` e a linha em branco), deixando a constante começar em `USO:`.

**4) Ramo de ajuda e novo ramo `--version`**, perto da linha atual `Some("help") | Some("--help") | Some("-h") | None`:

```rust
Some("--version") | Some("-V") => {
    println!("{}", banner());
    ExitCode::SUCCESS
}
Some("help") | Some("--help") | Some("-h") | None => {
    print!("{}\n\n{}", banner(), HELP);
    ExitCode::SUCCESS
}
```

O ramo de comando desconhecido (`eprintln!("vexrs: comando desconhecido ...")`) **não** leva banner.

**5) Teste** (no módulo de testes do CLI):

```rust
#[test]
fn banner_contains_the_official_tagline() {
    assert!(banner().contains("Verified EXposure Rules for Services"));
    assert!(banner().contains(env!("CARGO_PKG_VERSION")));
}
```

Saída esperada:

```
$ vexrs --version
vexrs 0.0.1 · Verified EXposure Rules for Services
```

### 5.3 CLI: `doctor` e `check` (P2, opcional)

- `format_doctor_checks` hoje começa com `"vexrs doctor:\n\n"` e o teste usa `contains("vexrs doctor:")`. Pode virar
  `format!("{}\n\nvexrs doctor:\n\n", banner())` sem quebrar o teste.
- A mensagem de sucesso do `check` (`"vexrs check: {} métodos, nenhuma violação."`) **não** precisa da frase. Se quiser reforçar a
  ideia sem repetir o slogan, troque por `"vexrs check: {} métodos verificados, nenhuma violação."`. (Nenhum teste depende desse texto.)
- Quando o CLI for traduzido para inglês (recomendado para o lançamento), a versão natural é
  `vexrs check: exposure rules verified for {} methods, 0 violations.`

### 5.4 Arquivos gerados por `vexrs new` (P1)

Em `cli/src/scaffold.rs`:

**README gerado** (bloco `let readme = format!(...)`), logo abaixo do título:

```rust
"# {0}\n\n\
 > Built with Vexrs: Verified EXposure Rules for Services.\n\n\
 Projeto criado com `vexrs new app {0}`.\n\n\
 ...
```

(Quando o repositório for público, troque `Vexrs` por um link.)

**`.proto` gerado** (`vexrs new service`), primeira linha, antes do comentário "Política propositalmente incompleta":

```rust
"// Vexrs: Verified EXposure Rules for Services.\n\
 // Política propositalmente incompleta: preencha os TODOs antes de rodar `vexrs check`.\n\
 syntax = \"proto3\";\n\n\
 ...
```

(Aproveite para remover o `(spec §14)` desse comentário: veja `docs/PUBLISH-READINESS.md` §8.)

Os testes de scaffold que comparam o conteúdo exato dos arquivos gerados (se houver) precisam do texto novo. Rode
`cargo test -p vexrs-cli` e ajuste o que acusar.

### 5.5 Log de subida do exemplo (P1)

Este é o momento mais "oportuno" para o slogan: **o servidor só chega aqui porque as regras foram verificadas**.

`examples/notes/server/src/main.rs`, logo depois de `let vexrs = Arc::new(vexrs_builder().build()?);`:

```rust
tracing::info!(
    tagline = vexrs_core::TAGLINE,
    methods = vexrs.model().method_count(),
    "exposure rules verified"
);
```

(`vexrs-core` já é dependência do `notes-server`; `Vexrs::model()` e `PolicyModel::method_count()` existem.)
**Não** coloque esse log dentro de `Vexrs::builder().build()` na biblioteca: biblioteca não deve decidir o que o app loga.

### 5.6 Descrições dos pacotes Rust (P0)

Em inglês (o `crates.io` é majoritariamente internacional). O slogan completo aparece **só nos três pacotes "porta de
entrada"**; os outros ficam com descrição própria e o rodapé curto.

| Crate | `description` |
|---|---|
| `vexrs-core` | `Core types for Vexrs, Verified EXposure Rules for Services: roles, actors, authorized state and typed IDs.` |
| `vexrs-policy` | `Exposure-rule model and invariants for Vexrs, Verified EXposure Rules for Services: validation, reports and explain.` |
| `vexrs-cli` | `Command-line tool for Vexrs, Verified EXposure Rules for Services: check, report, explain, new and gen.` |
| `vexrs-server` | `Request gate for Vexrs: authentication, exposure-rule enforcement and boot-time verification for tonic services.` |
| `vexrs-build` | `build.rs helper for Vexrs: reads exposure rules from .proto descriptors and fails the build on violations.` |
| `vexrs-errors` | `Typed error codes and safe public messages for Vexrs services.` |
| `vexrs-errors-derive` | `Derive macro for Vexrs errors: mandatory gRPC codes and public messages.` |
| `vexrs-testing` | `Security test harness for Vexrs: policy sweeps, tenant isolation and scenario tests.` |
| `vexrs-outbox` | `Optional transactional outbox and signed job context for Vexrs.` |
| `vexrs-store` | `Optional tenant-scoped persistence helpers and Postgres RLS support for Vexrs.` |

Isso também resolve o item "descrições com `spec §` e `ADR-020`" do relatório de publicação.

### 5.7 Documentação de crate: só o `vexrs-core` (P1)

`crates/vexrs-core/src/lib.rs`, início:

```rust
//! # vexrs-core
//!
//! **Vexrs: Verified EXposure Rules for Services.**
//!
//! Core types shared by every Vexrs crate:
//!
//! - [`Role`]: ordered roles.
//! - [`Actor`] and [`AuthorizedState`]: the only place a handler gets scope and actor from.
//! - [`typed_id!`]: nominal IDs instead of raw strings.
//! - [`SecretString`]: a secret that never shows up in logs.
//! - [`headers`]: header names of the wire protocol.
```

Os outros crates **não** repetem o slogan na documentação.

### 5.8 Contratos `.proto` (P1)

`proto/vexrs/policy/v1/policy.proto`, **antes** da primeira linha atual:

```protobuf
// Vexrs: Verified EXposure Rules for Services.
// This file defines the exposure rules (service, method and field policies) declared next to the contract.
//
```

Comentários não alteram o descriptor; só confirme `buf lint` depois.
`common.proto` **não** recebe o slogan.

### 5.9 Pacotes npm (P1)

Adicionar o campo `description` (hoje não existe):

| Arquivo | `description` |
|---|---|
| `packages/client/package.json` | `Vexrs client for TypeScript, Verified EXposure Rules for Services: gRPC-Web transport and interceptors.` |
| `packages/react/package.json` | `React hooks for Vexrs, Verified EXposure Rules for Services.` |
| `package.json` (raiz, privado) | `Vexrs monorepo, Verified EXposure Rules for Services.` |

### 5.10 README (P0)

**`README.en.md` (principal quando for internacionalizar):**

```markdown
# Vexrs

**Verified EXposure Rules for Services.**

> Rust + TypeScript framework where an incomplete access policy means the build or the server refuses to start.
> *"Verified" means checked automatically at build, boot and test time. It is not a formal proof.*
```

**`README.md` (português):**

```markdown
# Vexrs

**Verified EXposure Rules for Services** *(regras de exposição verificadas para serviços)*.

> Framework Rust + TypeScript: a política de acesso é declarada no contrato `.proto`, e o build ou o servidor **recusa subir**
> se ela estiver incompleta.
> *"Verified" significa verificado automaticamente no build, no boot e nos testes. Não é prova formal.*
```

### 5.11 Documentação e glossário (P1)

- Título de `docs/Whitepaper.md` (ou da página de arquitetura, quando fatiada): `# Vexrs: Verified EXposure Rules for Services`.
- `docs/QUICKSTART.md`: uma linha abaixo do título com o slogan.
- Glossário (Whitepaper §20 ou equivalente), nova linha:

| Termo | Definição |
|---|---|
| **Exposure rule** | A política declarada no `.proto` para um serviço, método ou campo (`ServicePolicy`, `MethodPolicy`, `FieldPolicy`): quem pode chamar, em que escopo, com que papel e com que limites |
| **Verified** | Checado automaticamente no build (`vexrs-build`), no boot (`Vexrs::builder().build()`) e nos testes (`vexrs-testing`). Não é prova formal |

- Seção curta "**O nome**" (3 linhas) explicando V-EX-R-S, com o mapa da tabela do §2.

### 5.12 GitHub (P0 e P2)

| Campo | Texto |
|---|---|
| **About / Description** (limite de 350 caracteres) | `Verified EXposure Rules for Services: Rust + TypeScript framework where an incomplete access policy means the build or the server refuses to start.` |
| **Topics** | `rust`, `typescript`, `grpc`, `protobuf`, `authorization`, `multi-tenant`, `security`, `react` |
| **Social preview** (imagem 1280×640) | "Vexrs" grande + `Verified EXposure Rules for Services` + `Rust + TypeScript` |
| **Título de release** | `v0.1.0: Verified EXposure Rules for Services` |

---

## 6. Teste de consistência (para a grafia não derivar)

`scripts/check-tagline.sh` (e um passo no CI):

```bash
#!/usr/bin/env bash
set -euo pipefail

TAG="Verified EXposure Rules for Services"
EXCL=(--exclude-dir=node_modules --exclude-dir=target --exclude-dir=.git)

# 1) Nenhuma variação de grafia (singular, "Exposition", caixa diferente do EX).
if grep -rniE "verified exposure rules for services" "${EXCL[@]}" \
    --include=*.md --include=*.rs --include=*.toml --include=*.json --include=*.proto . \
    | grep -v "$TAG"; then
  echo "ERRO: grafia do slogan fora do padrão (esperado: $TAG)"; exit 1
fi
if grep -rniE "verified exposition rules|verified exposure rules? for service([^s]|$)|verified exposure rule for services" \
    "${EXCL[@]}" --include=*.md --include=*.rs --include=*.toml --include=*.json --include=*.proto .; then
  echo "ERRO: variação incorreta do slogan"; exit 1
fi

# 2) A grafia exata existe nos lugares de identidade.
for f in README.md README.en.md crates/vexrs-core/src/lib.rs; do
  grep -qF "$TAG" "$f" || { echo "ERRO: slogan ausente em $f"; exit 1; }
done
echo "slogan ok"
```

Passo no CI (job leve, `ubuntu-latest`): `run: bash scripts/check-tagline.sh`.

---

## 7. Plano em commits pequenos

Todos com `Signed-off-by`. Sequência sugerida:

| # | Commit | Verifique |
|---|---|---|
| 1 | `feat(core): TAGLINE constante + teste` (§5.1) | `cargo test -p vexrs-core` |
| 2 | `feat(cli): banner com versão, --version e -V` (§5.2) | `cargo test -p vexrs-cli`; `cargo run -p vexrs-cli -- --version` |
| 3 | `docs: README com o slogan e a ressalva sobre "Verified"` (§5.10) | `lychee`/links |
| 4 | `chore(cargo): descrições em inglês com o slogan nos 3 pacotes de entrada` (§5.6) | `cargo metadata` |
| 5 | `chore(npm): description nos package.json` (§5.9) | `pnpm -r build` |
| 6 | `docs(proto): slogan na primeira linha do policy.proto` (§5.8) | `buf lint` |
| 7 | `feat(cli): slogan nos arquivos gerados por vexrs new` (§5.4) | `cargo test -p vexrs-cli` |
| 8 | `feat(example): log "exposure rules verified" na subida` (§5.5) | `cargo run -p notes-server` mostra a linha |
| 9 | `docs: título, QUICKSTART, glossário e seção "O nome"` (§5.11) | links |
| 10 | `ci: scripts/check-tagline.sh` (§6) | job verde |
| 11 | GitHub: descrição, *topics*, preview social (§5.12) | manual |

---

## 8. Checklist final

- [ ] `grep -rF "Verified EXposure Rules for Services"` aparece em: README (2), `vexrs-core` (lib + `Cargo.toml`), `vexrs-policy`
      (`Cargo.toml`), `vexrs-cli` (`Cargo.toml`, banner), `policy.proto`, scaffold, exemplo, 2 `package.json`, docs.
- [ ] **Nenhuma** ocorrência em mensagens de erro/violação, headers, logs por requisição ou nomes de teste.
- [ ] A ressalva "Verified não é prova formal" está visível no README.
- [ ] `vexrs --version` imprime a versão **do `Cargo.toml`** (não um texto fixo).
- [ ] `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `buf lint` e `scripts/check-tagline.sh` verdes.
- [ ] Descrição do GitHub e *topics* atualizados.

---

## 9. Limites desta análise

- Os trechos foram escritos contra o código atual **sem compilar**; nomes de funções e linhas podem ter mudado.
- Não verifiquei se "Vexrs" ou o slogan colidem com marcas existentes. Faça a busca de marca (no Brasil, INPI; também
  USPTO/EUIPO) antes de investir em arte, domínio e material de divulgação. Isto não é aconselhamento jurídico.
