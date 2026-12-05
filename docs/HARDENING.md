# Plano de endurecimento do Vexrs (hardening)

> **Para quem é:** desenvolvedores que vão trabalhar nas cinco pendências de maior risco do repositório.
> **Onde colocar:** `docs/HARDENING.md` (e linkar do `README.md` e do `CLAUDE.md`).
> **Origem:** leitura estática do repositório em dezembro de 2026. **Nada aqui foi executado** por quem escreveu
> o plano: não houve `cargo`, Postgres nem navegador. Toda afirmação sobre código cita arquivo e função para você
> conferir. Onde há incerteza, o texto diz.

---

## 0. Como usar este documento

### 0.1 Regra de escopo

**Congele features novas até as frentes H1 a H5 fecharem.** O repositório já tem largura suficiente
(core, policy, errors, build, server, testing, outbox, store, CLI, client, react, exemplo, skills). O que falta
é **prova**: que o que existe resiste a entradas hostis, roda contra infraestrutura real e compila nas versões que promete.

### 0.2 Convenções

- IDs: `H1` a `H5` são as frentes; `H1.3` é a tarefa 3 da frente 1. `E1`… são achados extras (§7).
- **Esforço** (estimativa grosseira, ajuste ao seu time): **S** = até meio dia · **M** = 1 a 2 dias · **L** = 3 dias ou mais.
- **Ambiente** indica o que a tarefa exige: `offline` (só o workspace), `crates.io`, `docker`, `browser`.
- Toda tarefa termina com **critério de pronto verificável por comando**. Se não dá para verificar por comando, a tarefa
  está mal definida: reescreva.
- Toda decisão de design vira ADR em `docs/adr/` (próximos números livres: **025 em diante**).
- Commits com `Signed-off-by` (`git commit -s`), como exige o `CONTRIBUTING.md` e o job `dco` do CI.
- Ao terminar cada tarefa, atualize **três lugares**: a seção "O que existe / O que falta" do `README.md`,
  o bloco "Estado atual" do `CLAUDE.md` e a tabela de progresso do §9 deste arquivo.

### 0.3 Regras duras (valem para todas as tarefas)

1. Não introduzir criptografia nova escrita à mão. Usar crates auditados (RustCrypto).
2. Negar por padrão: `UNSPECIFIED`, tipo não resolvido, escopo ausente ou campo desconhecido são **erro**, nunca permissão.
3. Detalhe interno nunca vai ao cliente; segredo nunca vai a log (`Debug`, `Display`, eventos, mensagens de pânico).
4. Acesso a recurso de outro tenant devolve `NotFound`, não `PermissionDenied`.
5. Sem ORM nem query builder no framework.
6. Toda correção de bug de segurança começa por um **teste que falha**.

---

## 1. Painel geral

| Frente | Risco | Gravidade | Ambiente | Bloqueada por | Esforço total |
|---|---|---|---|---|---|
| **H1** Criptografia do `JobContext` | HMAC/SHA-256 próprios; chaves aparecem em `Debug`; sem proteção contra replay | **Alta** | `crates.io` (parte offline possível) | acesso ao `crates.io` | M a L |
| **H2** Decoder de descriptor (`vexrs-build`) | Decoder manual; **tipo de requisição não resolvido vira lista vazia** (falha aberta em I7) | **Alta** (E1) / Média (resto) | offline + `protoc` | nada (E1); `crates.io` só para a troca opcional | M a L |
| **H3** RLS em Postgres real | Nunca testado; `SET LOCAL` por interpolação; papel do app pode burlar RLS | **Alta** | `docker` | nada além do Docker | L |
| **H4** Ponta a ponta real | Testes chamam o serviço em processo; sem TCP nem navegador; CORS `Any` | Média | `docker`, `browser` | H3 (parcial) | L |
| **H5** MSRV e matriz de CI | `rust-version = "1.75"` nunca testado; CI só em `stable`/Linux | Média | `crates.io` | — | S a M |

### 1.1 Grafo de dependências

```
H1.0 (aviso "experimental")  ── imediato, sem dependências
E1   (falha aberta em I7)    ── imediato, sem dependências  ← faça primeiro

H5.1 (medir MSRV) ──► H5.2..H5.7
H1.1 (vetores) ──► H1.2 (troca p/ RustCrypto) ──► H1.3..H1.7
H2.1 ──► H2.2 (matriz de fixtures) ──► H2.3 (fuzz) ──► H2.5 (diferencial, se houver prost-reflect)
H3.1 (ADR driver) ──► H3.2 (docker) ──► H3.3 (adapter) ──► H3.4..H3.8
H3.3 ──► H4.3 (e2e com Postgres)
H4.1 (TCP) ──► H4.2 (navegador) ──► H4.4 (CI e2e)
```

### 1.2 Ordem recomendada para um time pequeno

| Fase | O que | Quem pode fazer em paralelo |
|---|---|---|
| **A. Imediato (sem rede)** | H1.0, **E1/H2.1**, H1.1, H2.2, H2.3, E2 (leak no `Debug`) | 2 pessoas |
| **B. Com `crates.io`** | H1.2 a H1.7, H5 inteira, H2.5 (opcional) | 2 pessoas |
| **C. Com Docker** | H3 inteira | 1 pessoa |
| **D. Com navegador** | H4 inteira | 1 pessoa, depois de H3.3 |

---

## 2. H1: criptografia do `JobContext` (`crates/vexrs-outbox/src/job.rs`)

### 2.1 Situação atual (verificada na leitura)

| Peça | Onde | Observação |
|---|---|---|
| `sha256`, `hmac_sha256` | `job.rs`, funções privadas | Implementação própria "em Rust puro para operar sem dependências externas" (comentário no código) |
| `constant_time_eq` | `job.rs`, função privada | Comparação manual com acumulador `diff \|= x ^ y`. Retorna cedo se os tamanhos diferem (aceitável aqui, o tamanho do MAC é público) |
| Teste de vetor | `rfc4231_hmac_sha256_test_vector` | **Um** vetor só (RFC 4231, caso 2) |
| Canonicalização | `canonical_signing_bytes` | Campos com **prefixo de tamanho** (`len:valor\n`). **Isso está certo** e evita ambiguidade de concatenação |
| Envelope | `SignedJobContext::encode/decode` | 13 campos em hex separados por `.`. `decode` exige exatamente 13 partes |
| Ordem de verificação | `JobVerifier::verify_signed` | MAC primeiro, depois profundidade, expiração, `purpose`, revogação. **Ordem correta** |
| Chaves | `JobKeyRing { active_key_id, keys: HashMap<String, Vec<u8>> }` com `#[derive(Debug, Clone)]` | **Problema E2** (§2.4) |
| Tamanho mínimo da chave | `JobKeyRing::new/rotate` | 16 bytes |

### 2.2 Problemas, em ordem de gravidade

| # | Problema | Efeito |
|---|---|---|
| P1 | Primitivas criptográficas escritas à mão, com 1 vetor de teste | Um bug sutil (padding, rotação, constante) pode passar despercebido e invalidar a autenticidade do contexto |
| P2 | `JobKeyRing` deriva `Debug` e `Clone` com os bytes da chave em `Vec<u8>` | `tracing::debug!("{:?}", keyring)`, um `unwrap()` que imprime o valor ou uma mensagem de pânico vazam o segredo (**achado E2**) |
| P3 | Sem `zeroize` | A chave permanece na memória após o `drop` |
| P4 | Sem proteção contra replay | Um contexto assinado válido pode ser reapresentado a outro worker até expirar (TTL padrão de 15 min) |
| P5 | `decode` sem limite de tamanho da entrada | Entrada gigante vira alocação gigante (`hex_decode` + `String`) |
| P6 | Sem verificação de `issued_at` no futuro nem tolerância a relógio | Contexto emitido "do futuro" é aceito até expirar; relógios dessincronizados causam falhas ou janelas maiores |
| P7 | Sem TTL máximo no verificador | Quem controla a chave de assinatura define o TTL; um emissor com bug pode assinar contexto de 10 anos |
| P8 | Revogação só para `Actor::User` | `ApiKey` e `ResourceHolder` nunca são revogáveis |
| P9 | Chave mínima de 16 bytes | Para HMAC-SHA256, recomende 32 bytes |

### 2.3 Tarefas

#### H1.0: aviso imediato (S, offline)
Marcar o `JobContext` como **experimental** até H1.2 e H1.3 fecharem.
- [x] Doc comment no topo de `job.rs`: "Experimental: criptografia própria; não usar em produção até H1.2".
- [x] `README.md`, `docs/Whitepaper.md` §7.13 e FAQ ("O contexto de segurança chega aos workers?"): trocar "Sim ✅" por
      "Implementado, **experimental** (veja `docs/HARDENING.md` H1)".
- **Pronto quando:** `grep -rn "experimental" README.md docs/Whitepaper.md crates/vexrs-outbox/src/job.rs` mostra os três lugares.

#### H1.1: rede de segurança antes de trocar (M, offline)
Antes de substituir, ampliar os testes do código atual. Eles serão o contrato da troca.
- [x] **SHA-256** (FIPS 180-4 / NIST): vazio, `"abc"`, a mensagem de 448 bits, 1.000.000 × `'a'`, e entradas nos limites de
      padding (55, 56, 57, 63, 64, 65 bytes).
      - `SHA-256("")` = `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
      - `SHA-256("abc")` = `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`
- [x] **HMAC-SHA256**: **todos** os casos da RFC 4231 (§4.2 a §4.8), em especial os de chave maior que o bloco (casos 6 e 7).
      Copie os vetores **do texto da RFC**, não de memória.
      - Caso 1: chave `0x0b` × 20, dado `"Hi There"` → `b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7`
- [x] **Teste de propriedade** (`proptest`, se disponível; senão um laço com gerador pseudoaleatório fixo):
      mudar 1 bit em qualquer campo do contexto ou na assinatura ⇒ `JobError::InvalidSignature`.
- [x] **Teste de canonicalização:** dois contextos diferentes nunca geram os mesmos `canonical_signing_bytes`
      (inclua valores com `\n`, `:`, `.` e comprimentos que "deslizam" entre campos).
- [x] **Teste de rotação:** assinatura com chave retirada (`retire_key`) é rejeitada; com chave antiga ainda presente, é aceita.
- **Pronto quando:** `cargo test -p vexrs-outbox` passa com os novos testes e eles falham se você alterar uma constante de `K`.
  (Sabote de propósito uma constante, confirme a falha, desfaça.)

#### H1.2: trocar por RustCrypto (M, `crates.io`)
- [ ] Adicionar `sha2`, `hmac`, `subtle` e `zeroize` ao `crates/vexrs-outbox/Cargo.toml` (use `cargo add`, que resolve a
      versão atual; fixe com `Cargo.lock`).
- [ ] **Manter o código antigo sob `#[cfg(test)]`** como *oráculo diferencial* durante a transição:
      um teste compara `hmac_sha256_manual` com a implementação nova em milhares de entradas aleatórias de tamanhos variados.
      Quando o teste diferencial estiver verde em CI por alguns dias, **apagar o código manual** em um commit separado.
- [ ] Esboço (ajuste à versão do crate):

```rust
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

fn mac(key: &[u8], msg: &[u8]) -> HmacSha256 {
    // HMAC aceita chave de qualquer tamanho: new_from_slice só falha em tipos de tamanho fixo.
    let mut m = HmacSha256::new_from_slice(key).expect("HMAC aceita qualquer tamanho de chave");
    m.update(msg);
    m
}

fn sign(key: &[u8], msg: &[u8]) -> [u8; 32] {
    mac(key, msg).finalize().into_bytes().into()
}

fn verify(key: &[u8], msg: &[u8], tag: &[u8]) -> bool {
    // `verify_slice` compara em tempo constante.
    mac(key, msg).verify_slice(tag).is_ok()
}
```

- [ ] Em `verify_mac`, trocar `constant_time_eq(&expected, &provided)` por `verify(...)` (não recalcular e comparar à mão).
- [ ] Remover `hex_encode`/`hex_decode` próprios **só se** trocar por o crate `hex` for realmente melhor. Opcional; o
      código atual é simples e testado.
- **Pronto quando:** `cargo test -p vexrs-outbox` verde, teste diferencial verde, e `grep -n "fn sha256\|fn hmac_sha256\|fn constant_time_eq" crates/vexrs-outbox/src` não retorna nada fora de `#[cfg(test)]`.

#### H1.3: segredo que não vaza (S a M, offline para a parte de `Debug`)
Corrige o **P2/E2** (pode ser feito **sem rede**, antes de H1.2).
- [x] Escrever o teste primeiro:
```rust
#[test]
fn keyring_debug_never_prints_key_material() {
    let ring = JobKeyRing::new("k1", b"super-secret-hmac-key-01-32bytes").unwrap();
    let dump = format!("{:?}", ring);
    assert!(!dump.contains("super-secret"));
    // `Vec<u8>` derivado imprime os bytes em decimal (ex.: [115, 117, ...]): garanta que não há lista de números.
    assert!(!dump.contains("[115"));
}
```
- [x] Criar `SecretBytes(Vec<u8>)` com `Debug` que imprime `SecretBytes([REDACTED; N bytes])`, sem `Display`.
      (`vexrs_core::SecretString` já faz isso para texto; replicar para bytes.)
- [x] Trocar `HashMap<String, Vec<u8>>` por `HashMap<String, SecretBytes>`.
- [ ] Depois de H1.2: `Zeroizing<Vec<u8>>` (crate `zeroize`) e implementar `Drop` que zera. *(Nota: `Drop` em Rust seguro com `fill(0)` + `compiler_fence` já aplicado; falta trocar para `zeroize` em H1.2.)*
- [x] Avaliar remover `Clone` de `JobKeyRing` (se for necessário clonar, que seja explícito: `fn duplicate(&self)`).
- **Pronto quando:** o teste acima passa; `grep -rn "derive(.*Debug.*)" crates/vexrs-outbox/src/job.rs` não mostra `Debug` em tipo que guarde bytes de chave sem redação.

#### H1.4: proteção contra replay (M, offline)
- [x] **ADR-025:** escolher entre (a) `job_id` aleatório de 128 bits dentro do contexto assinado + `ReplayGuard` no worker;
      (b) delegar ao `id` da linha de outbox (um job só é processado uma vez porque a linha é consumida);
      (c) aceitar replay dentro do TTL e documentar. *(Decisão: alternativa (a) registrada no ADR-025.)*
- [x] Se (a): `JobContext::new` ganha `job_id` (aleatório; `getrandom` já está no `Cargo.lock`), entra na canonicalização,
      e o envelope passa a `v2` com 14 campos (manter leitura de `v1` rejeitando, não aceitando sem `job_id`).
- [x] `trait ReplayGuard { fn first_seen(&self, job_id: &str, expires_at: u64) -> bool; }` com implementação em memória
      (`InMemoryReplayGuard`) e ponto de extensão para Redis/Postgres.
- **Pronto quando:** teste "mesmo envelope verificado duas vezes ⇒ segunda falha com `JobError::Replayed`".

#### H1.5: limites e relógio (S, offline)
- [x] `SignedJobContext::decode`: rejeitar `raw.len() > MAX_ENVELOPE_LEN` (sugestão: 2 KiB) **antes** de qualquer alocação.
- [x] `JobVerifier::with_max_ttl(Duration)` (padrão: `DEFAULT_JOB_TTL`); rejeitar `expires_at - issued_at > max_ttl`.
- [x] `JobVerifier::with_clock_skew(Duration)` (padrão: 30 s); rejeitar `issued_at > now + skew`.
- [x] Chave mínima 32 bytes em `JobKeyRing::new/rotate` (atualizar testes que usam chaves de 23 bytes).
- **Pronto quando:** testes para cada limite, incluindo o limite exato (borda) e um acima.

#### H1.6: revogação para todos os atores (S a M, offline)
- [x] `RevocationChecker` ganha `is_actor_revoked(&Actor) -> bool` (manter `is_user_revoked` como método com implementação
      padrão que delega, para não quebrar quem já implementa).
- [x] `verify_signed` passa a consultar para `User`, `ApiKey` e `ResourceHolder`.
- **Pronto quando:** teste com API key revogada rejeitada.

#### H1.7: documentação do modelo de ameaça (S)
- [x] `docs/spec/jobcontext.md`: o que o `JobContext` garante (integridade, expiração, escopo, finalidade), o que **não**
      garante (confidencialidade: o conteúdo é só hex, não cifrado; replay sem H1.4; revogação instantânea), formato do envelope
      e política de rotação de chaves (como rodar `rotate` e quando chamar `retire_key`).
- [ ] Remover o aviso de H1.0 **somente quando H1.1 a H1.6 estiverem concluídas** *(aguarda troca para RustCrypto em H1.2)*.

### 2.4 Critério de pronto da frente H1
Todos os itens H1.0 a H1.7 marcados, e `cargo test -p vexrs-outbox` + `cargo clippy -p vexrs-outbox -- -D warnings` verdes.

---

## 3. H2: decoder de descriptor (`crates/vexrs-build/src/lib.rs`)

### 3.1 Situação atual (verificada na leitura)

- `compile_descriptor_bytes` chama o binário `protoc` (`resolve_protoc()` lê a env `PROTOC`, senão usa `protoc` do `PATH`)
  e devolve os bytes do `FileDescriptorSet`.
- `policy_model_from_descriptor_bytes` decodifica o wire format **à mão**, com `prost::encoding` (`decode_key`, `decode_varint`, `skip`).
- Números de campo tratados (do `descriptor.proto`, que são estáveis):

| Mensagem | Campos lidos |
|---|---|
| `FileDescriptorSet` | `file` (1) |
| `FileDescriptorProto` | `package` (2), `message_type` (4), `service` (6) |
| `DescriptorProto` | `name` (1), `field` (2), `nested_type` (3) |
| `FieldDescriptorProto` | `name` (1), `options` (8) → extensão `50102` |
| `ServiceDescriptorProto` | `name` (1), `method` (2), `options` (3) → extensão `50100` |
| `MethodDescriptorProto` | `name` (1), `input_type` (2), `options` (4) → extensão `50101` |

- Valores de enum desconhecidos viram `Unspecified` (por exemplo `surface_from_i32`), o que dispara erro (I2/I3). **Isto fecha em falha.**
- Quando há serviços mas **nenhuma** option foi lida, o erro específico `MissingExtensions` é devolvido. **Bom.**
- Testes atuais (4): modelo do `examples/notes`, regressão `prost_types` descarta options, ciclo `build.rs`→binário, proto quebrado + `FieldPolicy`.

### 3.2 Problemas

| # | Problema | Gravidade |
|---|---|---|
| **E1** | `policy_model_from_descriptor_bytes` faz `message_fields.get(lookup_key).cloned().unwrap_or_default()`. Se o tipo de requisição **não for encontrado**, `request_fields` fica **vazio** em silêncio, e a **I7 (campos de escopo proibidos) deixa de ser verificada para aquele método**. É **falha aberta** | **Alta** |
| P2 | I7 só olha campos de **nível superior** da requisição. `data.tenant_id` dentro de uma mensagem aninhada não é detectado | Média (decisão de design) |
| P3 | Faltam testes com `oneof`, `map`, `optional`, `repeated`, enum, tipos importados, streaming, serviço sem pacote, nomes repetidos em pacotes diferentes | Média |
| P4 | `read_len_delimited` faz `decode_varint(buf)? as usize` antes de comparar com `buf.remaining()`; em alvo de 32 bits, `u64 as usize` trunca | Baixa a Média |
| P5 | Sem limite de profundidade em `decode_message` (recursão em `nested_type`) | Baixa (entrada vem do `protoc`, mas o decoder é público) |
| P6 | Sem teste de entrada malformada (truncada, varint gigante, wire type inesperado): o decoder **nunca deve entrar em pânico** | Média |
| P7 | Dependência do binário `protoc` instalado; versão não verificada (`optional` em proto3 exige protoc recente) | Média |
| P8 | Semântica de opção repetida/mesclada não testada (`option (m) = {auth: REQUIRED}; option (m).min_role = MEMBER;`) | Média |

### 3.3 Tarefas

#### H2.1 / E1: parar a falha aberta (S, offline) — **FAÇA PRIMEIRO**
- [x] Teste que falha hoje: construir um `FileDescriptorSet` (bytes) em que o `input_type` de um método aponta para um tipo
      **ausente** do conjunto, e afirmar que `policy_model_from_descriptor_bytes` devolve **`Err`**.
- [x] Adicionar `BuildCheckError::UnresolvedRequestType { method: String, type_name: String }`.
- [x] Trocar `unwrap_or_default()` por `ok_or_else(...)?`.
- [x] Atenção a duas exceções legítimas, tratadas **de forma explícita** (não por cair no `default`):
      mensagens vazias do próprio conjunto (existem, com zero campos) e tipos *well-known* (`google.protobuf.Empty` etc.),
      que vêm de `--include_imports`. Confirme que o `protoc` é chamado com `--include_imports` (já é no `compile_descriptor_bytes`).
- **Pronto quando:** o teste novo passa; o teste do `examples/notes` continua passando; `grep -n "unwrap_or_default" crates/vexrs-build/src/lib.rs` não encontra a linha do lookup.

#### H2.2: matriz de fixtures `.proto` (M, offline com `protoc`)
Criar `crates/vexrs-build/tests/fixtures/*.proto` e `crates/vexrs-build/tests/matrix.rs`. Cada linha da tabela é um teste.

| Recurso | Fixture | Resultado esperado |
|---|---|---|
| Requisição em mensagem **aninhada** (`Outer.Inner`) | `nested_request.proto` | `request_fields` resolvidos; I7 detecta `tenant_id` |
| `oneof` com campo `tenant_id` | `oneof.proto` | I7 detecta (campos de `oneof` aparecem em `field`) |
| `map<string, string>` | `map.proto` | Não quebra o decoder; entrada sintética `...Entry` não vira falso positivo |
| `optional` (proto3) | `optional.proto` | Campo lido normalmente |
| `repeated`, enum, `bytes` | `scalars.proto` | Idem |
| Tipos importados (`google.protobuf.Empty`, `Timestamp`, `Any`) | `wkt.proto` | Resolvidos via `--include_imports` |
| Mesmo nome de mensagem em **pacotes diferentes** | `dup_names_a.proto`, `dup_names_b.proto` | Resolução por nome completo, sem colisão |
| Dois arquivos no **mesmo pacote** | `same_pkg_*.proto` | Ambos os serviços aparecem |
| **Serviço sem `package`** | `no_package.proto` | Nome completo sem ponto inicial; decisão: aceitar ou rejeitar (registrar no ADR-026) |
| **Streaming** (client, server, bidi) | `streaming.proto` | **Decisão (ADR-026):** ver §3.4 |
| Enum de política com **valor numérico desconhecido** (injetado nos bytes) | teste em memória | `Unspecified` ⇒ I2/I3, nunca permissão |
| Opção aplicada **duas vezes** / mesclada | `repeated_option.proto` | Comportamento igual ao do `protoc`; documentar |
| Arquivo `proto2` com options | `proto2.proto` | Rejeitar ou aceitar de forma explícita |
| `FieldPolicy.target` com `reason` vazio | `target_no_reason.proto` | I12 |
| Método sem nenhuma option | `no_policy.proto` | I1 |

- **Pronto quando:** `cargo test -p vexrs-build` roda a matriz inteira e cada linha é um teste nomeado.

#### H2.3: entrada hostil e fuzz (M, offline)
- [x] **Teste de propriedade** (sem dependência): para cada prefixo `bytes[..n]` de um descriptor válido, a função devolve
      `Ok` ou `Err`, **nunca pânico**. Idem para mutações de 1 byte.
- [x] Corrigir P4: comparar `len` (ainda `u64`) com `buf.remaining() as u64` **antes** de converter para `usize`.
- [x] Corrigir P5: limite de profundidade (sugestão: 32) em `decode_message`, com `BuildCheckError::Decode("profundidade excedida")`.
- [ ] Opcional (`crates.io` + nightly): alvo `cargo fuzz` em `crates/vexrs-build/fuzz/fuzz_targets/descriptor.rs`.
- **Pronto quando:** o teste de prefixos/mutações passa e o fuzz (se existir) roda 5 minutos sem falha.

#### H2.4: dependência do `protoc` (S a M)
- [x] `resolve_protoc()` + verificação de versão: rodar `protoc --version`, extrair a versão e exigir o mínimo
      documentado (`>= 3.15` para `proto3 optional`; decisão registrada no ADR-027).
- [x] Mensagem de erro com instruções: instalar via gerenciador do sistema, ou definir `PROTOC`.
- [x] Avaliar `protoc-bin-vendored` como fallback: decisão registrada no **ADR-027** (manter `protoc >= 3.15` instalado, sem embutir binários).
- [x] `docs/` e `README.md`: pré-requisitos por sistema operacional (Linux, macOS, Windows).
- **Pronto quando:** teste do erro "protoc ausente" (com `PROTOC=/caminho/inexistente`) e do "protoc antigo demais" (com um script falso).

#### H2.5: segundo caminho com `prost-reflect` e comparação (M a L, `crates.io`)
- [ ] `cargo add prost-reflect` (e `protox`, se quiser eliminar o `protoc`).
- [ ] Implementar `policy_model_from_pool(&DescriptorPool) -> PolicyModel`.
- [ ] **Teste diferencial:** para **todas** as fixtures do H2.2 e para `proto/` + `examples/notes/proto`,
      `policy_model_from_descriptor_bytes(bytes) == policy_model_from_pool(pool)`.
- [ ] Decidir (ADR-027): manter o decoder manual como *oráculo de teste*, mantê-lo como padrão, ou removê-lo. Se divergir em
      qualquer fixture, **investigar antes de escolher**.
- **Pronto quando:** teste diferencial verde e ADR-002/011/027 atualizados.

### 3.4 Decisões de design a registrar (ADR-026)
1. **Streaming:** o `VexrsGateLayer` decide na entrada do método. Proposta de nova invariante **I13**:
   método com `client_streaming` ou `server_streaming` **não pode** ter `idempotent: true`; e `rate` conta por *abertura de stream*.
   Para isso, o decoder precisa ler `client_streaming` (5) e `server_streaming` (6) do `MethodDescriptorProto`,
   e `MethodInfo` ganhar esses campos.
2. **I7 recursiva:** escanear mensagens aninhadas? Custo: falsos positivos (`address.user_id` legítimo). Proposta:
   parâmetro `scan_depth` em `ValidateOptions` (padrão 1 = comportamento atual), com `target` por campo como válvula.
3. **Serviço sem pacote:** rejeitar (I3/I4) é a opção mais simples e segura.
4. **proto2:** rejeitar com mensagem clara.

### 3.5 Critério de pronto da frente H2
H2.1 a H2.4 concluídos e os ADRs 026 (e 027, se H2.5 for feito) escritos. H2.5 é desejável, não bloqueia.

---

## 4. H3: RLS em Postgres real (`crates/vexrs-store`)

### 4.1 Situação atual (verificada na leitura)

- `PostgresRls { org_setting: "app.organization_id", tenant_setting: "app.tenant_id" }`.
- `set_local_statements(scope)` devolve `SET LOCAL app.organization_id = '<id>'; ...`, **interpolando texto**; a segurança
  depende de `validate_id` (somente `[A-Za-z0-9_-]`, até 128). Não é injeção hoje, mas depende de um invariante implícito.
- `session_bindings(scope)` **já existe** e devolve pares `(setting, valor)` "prontos para `set_config($1, $2, true)`".
  Falta usá-lo de verdade.
- `table_policy_sql(table)` gera `ENABLE ROW LEVEL SECURITY`, **`FORCE ROW LEVEL SECURITY`**, `DROP POLICY IF EXISTS` e
  `CREATE POLICY ... USING (...) WITH CHECK (...)` comparando `organization_id` e `tenant_id` com `current_setting(..., true)`.
  `validate_sql_identifier` aceita `schema.tabela`.
- `RlsSessionAdapter::begin_scoped` só tem a implementação `InMemoryRlsAdapter`, que **grava as strings** e não fala com banco.
- Não há driver SQL no workspace.

### 4.2 Problemas e riscos

| # | Risco | Detalhe |
|---|---|---|
| R1 | Nunca executado contra Postgres | Todo o comportamento de RLS é hipótese |
| R2 | Interpolação em `SET LOCAL` | Funciona hoje por causa do `validate_id`, mas é frágil a qualquer mudança futura da validação |
| R3 | **Papel do app** com `SUPERUSER` ou `BYPASSRLS` ignora RLS | `FORCE ROW LEVEL SECURITY` cobre o **dono** da tabela, mas **não** superusuário nem `BYPASSRLS` |
| R4 | Escopo da configuração | `set_config(..., true)` e `SET LOCAL` valem **só na transação**. Com `false` (escopo de sessão), o valor **vaza** entre usuários do mesmo pool de conexões |
| R5 | Valor ausente | Após o fim da transação, `current_setting('app.tenant_id', true)` pode devolver `NULL` **ou string vazia** (comportamento de GUC personalizada). A política precisa fechar nos dois casos |
| R6 | Views e funções `SECURITY DEFINER` | Podem executar com os privilégios do dono e **burlar** RLS |
| R7 | SQL arbitrário do app | Qualquer código que consiga executar `SET`/`RESET`/`set_config` pode trocar o tenant. RLS por configuração de sessão protege contra **esquecer o filtro**, não contra código malicioso |
| R8 | Índices | `USING` por `organization_id, tenant_id` sem índice composto degrada consultas |

### 4.3 Tarefas

#### H3.1: ADR-028 e desenho do pacote (S)
- [ ] Escolher driver: `sqlx` (assíncrono, verificação em compilação opcional) ou `tokio-postgres`. Registrar critério e custos.
- [ ] **Não** acoplar o `vexrs-store` ao driver. Criar um crate **`vexrs-store-postgres`** (ou *feature* desligada por padrão)
      que implementa `RlsSessionAdapter`. O `vexrs-store` continua sem driver, coerente com a regra "sem ORM".
- [ ] Definir o tipo da sessão devolvida: uma transação que **deve** ser confirmada ou revertida; o `Drop` sem commit reverte.

#### H3.2: Postgres para desenvolvimento e CI (S, docker)
- [ ] `docker-compose.yml` (Postgres, versão suportada atual; registre qual):
```yaml
services:
  postgres:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD: postgres
      POSTGRES_DB: vexrs
    ports: ["5432:5432"]
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U postgres"]
      interval: 3s
      retries: 20
```
- [ ] `Makefile`: `make db-up`, `make db-down`, `make test-pg`.
- [ ] Job de CI com *service container* (ver §8.2).
- [ ] Variável `DATABASE_URL` documentada; testes de Postgres **pulam com mensagem clara** se ela não existir
      (para não quebrar quem roda `cargo test` sem Docker), mas **falham no CI** (variável `VEXRS_REQUIRE_PG=1`).

#### H3.3: adaptador real com parâmetros ligados (M a L, docker)
- [ ] `PostgresRlsAdapter::begin_scoped(&scope)`: `BEGIN`, depois
```sql
SELECT set_config($1, $2, true), set_config($3, $4, true);
```
      com os 4 valores **ligados** a partir de `PostgresRls::session_bindings` (nunca concatenados).
- [ ] O terceiro argumento de `set_config` é **sempre `true`** (local à transação). Teste de regressão que falha se for `false`.
- [ ] Marcar `set_local_statements` como `#[deprecated(note = "use session_bindings com set_config parametrizado")]`
      depois que o adaptador real existir; manter os testes antigos.
- [ ] Operações do `ScopedSession`: executar consultas **dentro** da transação aberta; `commit()`/`rollback()` explícitos.
- **Pronto quando:** teste de integração abre sessão para `acme/prod`, executa `SELECT current_setting('app.tenant_id', true)`
  e vê `prod`; depois do `commit`, em **outra** transação na **mesma conexão**, vê `NULL` ou `''`.

#### H3.4: esquema e política (M, docker)
- [ ] Tabela de teste `notes(id, organization_id, tenant_id, title, ...)` com
```sql
CHECK (organization_id <> '' AND tenant_id <> '')
```
      (fecha o caso R5: nunca existe linha com valor vazio que "case" com configuração vazia).
- [ ] Aplicar `table_policy_sql("notes")` **sem edição manual** e testar o resultado exato.
- [ ] Índice `(organization_id, tenant_id, id)`; `EXPLAIN` mostrando uso do índice para `SELECT ... WHERE id = $1`.
- [ ] Revisar o DDL gerado: `current_setting('app.x', true)` devolve texto; comparar com colunas `text`/`varchar`.
      Se as colunas forem `uuid`, a política precisa de *cast*; registrar a convenção (IDs do Vexrs são texto `[A-Za-z0-9_-]`).

#### H3.5: papel do aplicativo seguro (M, docker)
- [ ] Script de criação do papel do app **sem** privilégios perigosos:
```sql
CREATE ROLE vexrs_app LOGIN PASSWORD '...' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
GRANT SELECT, INSERT, UPDATE, DELETE ON notes TO vexrs_app;
```
- [ ] Função **de verificação no boot**: `PostgresRlsAdapter::verify_role_is_safe()` executa
```sql
SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user;
```
      e **recusa subir** se qualquer um for `true` (mesma filosofia da §8: o servidor não sobe em estado inseguro).
- [ ] Teste: conectar como `postgres` (superusuário) e como `vexrs_app`; o primeiro deve ser recusado.

#### H3.6: suíte adversarial contra o banco real (L, docker)
Cada item é um teste de integração.

| # | Cenário | Esperado |
|---|---|---|
| 1 | Sem configuração de escopo, `SELECT * FROM notes` | 0 linhas |
| 2 | Escopo `acme/prod`, ler registro de `acme/dev` por `id` | 0 linhas (o framework traduz para `NotFound`) |
| 3 | Escopo `acme/prod`, `UPDATE`/`DELETE` em linha de `acme/dev` | 0 linhas afetadas |
| 4 | Escopo `acme/prod`, `INSERT` com `tenant_id = 'dev'` | **Erro** por `WITH CHECK` |
| 5 | `INSERT` pelo helper do framework | `tenant_id`/`organization_id` vêm do escopo, nunca do chamador |
| 6 | Duas tarefas concorrentes, tenants diferentes, **pool com 1 conexão** | Cada uma só vê o seu; nenhum vazamento entre as transações |
| 7 | Transação A (tenant a) confirma; transação B sem escopo na **mesma conexão** | B vê 0 linhas (R4/R5) |
| 8 | Id com aspas, ponto e vírgula, `--` | Rejeitado por `validate_id` antes de qualquer SQL; e, no adaptador novo, nem chegaria ao SQL por estar ligado como parâmetro |
| 9 | Papel com `BYPASSRLS` | `verify_role_is_safe` recusa |
| 10 | Tabela sem `ENABLE ROW LEVEL SECURITY` | Teste de **checagem de esquema** falha (função `assert_rls_enabled(table)`) |
| 11 | View sobre a tabela, dono superusuário | Documentar o desvio; recomendar `security_invoker` (Postgres 15 ou mais novo) e testar |
| 12 | Plano de execução com 100 mil linhas de 1.000 tenants | Consulta usa o índice; registrar o tempo |

#### H3.7: integrar ao exemplo (M, docker)
- [ ] `examples/notes/server`: trocar `NotesStore` em memória por uma implementação sobre o adaptador (mantendo a em memória
      para testes rápidos).
- [ ] Migrações em `examples/notes/migrations/` (SQL puro, aplicadas por um passo explícito, não escondidas).
- [ ] Rodar a suíte `notes_e2e` contra as **duas** implementações (memória e Postgres) com o mesmo código de teste.

#### H3.8: documentação de ameaça (S)
- [ ] `docs/spec/rls.md`: o que o RLS garante e o que **não** garante (R3, R6, R7), como configurar o papel, como migrar,
      como auditar (`pg_policies`), e o que fazer com `pgbouncer` em modo *transaction* (compatível com `set_config(..., true)`;
      **incompatível** com configuração de sessão).
- [ ] Atualizar `Whitepaper.md` §7.11 e o FAQ sobre isolamento até o banco.

### 4.4 Critério de pronto da frente H3
H3.1 a H3.7 concluídos; a suíte adversarial (H3.6) passa no CI com Postgres; `verify_role_is_safe` é chamado no boot do exemplo.

---

## 5. H4: ponta a ponta real

### 5.1 Situação atual (verificada na leitura)

- `examples/notes/server/tests/notes_e2e.rs` tem 4 testes: `tonic_named_service_matches_descriptor_name`,
  `sweep_policy_passes_against_real_tonic_notes_service`, `notes_e2e_crud_and_tenant_isolation_over_real_tonic_service` e
  `grpc_web_browser_request_and_cors_headers_work`. Todos constroem o serviço (`build_app`) e **chamam `svc.call(request)`
  direto** (tower), **sem abrir porta TCP e sem navegador**.
- `main.rs` monta `Server::builder().accept_http1(true)` com as camadas, de fora para dentro:
  `CorsLayer` → `GrpcWebLayer` → `VexrsTelemetryLayer` → `StripSourceDetailsLayer` → `VexrsGateLayer`.
- `grpc_web_cors_layer()` usa **`allow_origin(Any)`**. Aceitável para demonstração, **perigoso se copiado** para produção.
- `examples/notes/web` **não existe**. `buf` não estava instalado no ambiente de quem desenvolveu.

### 5.2 Níveis de teste que faltam

| Nível | O que prova | Ambiente |
|---|---|---|
| **L1** TCP real | O servidor sobe numa porta, fala HTTP/2 (gRPC) e HTTP/1.1 (gRPC-Web) e responde com os headers certos | offline |
| **L2** Navegador real | `@vexrs/client` + `@vexrs/react` funcionam num navegador de verdade contra o servidor Rust | browser |
| **L3** Com banco | L1/L2 com a implementação sobre Postgres (H3) | docker + browser |

### 5.3 Tarefas

#### H4.1: L1, teste por TCP (M, offline)
- [x] Teste de integração que faz `TcpListener::bind("127.0.0.1:0")`, sobe o servidor com `serve_with_incoming_shutdown`
      em uma tarefa e descobre a porta.
- [x] **Cliente gRPC (HTTP/2)** por TCP real via `hyper::client::conn::http2`.
- [x] **Cliente gRPC-Web (HTTP/1.1)** por TCP real via `hyper::client::conn::http1`, enviando o *frame* gRPC e conferindo o
      `content-type: application/grpc-web`.
- [x] Verificar **por fio**: pré-voo `OPTIONS` com origem permitida e **não** permitida; presença de `grpc-status` e
      `grpc-message` nos `access-control-expose-headers`; ausência de `x-vexrs-source-details-bin` na resposta;
      cabeçalho `x-vexrs-idempotent-replay` na repetição.
- [x] Cenários negativos: sem credencial (`Unauthenticated`), **duas credenciais** (`Unauthenticated`, modo `strict`),
      papel insuficiente, método inexistente (`POLICY_MISSING` negado).
- **Pronto quando:** `cargo test -p notes-server` roda os testes por TCP sem depender de portas fixas.

#### H4.2: CORS configurável e seguro (S, offline)
- [x] Substituir `allow_origin(Any)` por lista vinda de `VEXRS_ALLOWED_ORIGINS` (separada por vírgulas). **Padrão: nenhuma origem**
      (negar por padrão), e o exemplo define `http://localhost:5173` explicitamente.
- [x] Teste: origem fora da lista **não** recebe `access-control-allow-origin`.
- [x] Comentar no código que `Any` é inaceitável com credenciais em cookie; o Vexrs usa `Authorization`, mas a regra vale.
- [x] Revisar `expose_headers`: conferir que inclui os headers que o cliente precisa ler (`grpc-status`, `grpc-message`,
      `retry-after`, `x-vexrs-idempotent-replay`, `x-vexrs-version`).

#### H4.3: aplicação web de prova (L, browser)
Criar `examples/notes/web/` (Vite + React + TypeScript).
- [ ] Gerar tipos: `buf generate --path examples/notes/proto` (saída em `examples/notes/web/src/gen`, já no `.gitignore`).
      Instale o `buf` e rode `buf lint` primeiro; corrija o que acusar em `proto/` e no exemplo.
- [ ] `src/main.tsx` com `VexrsProvider`, `createVexrsTransport` e `contextInterceptor` (token e contexto por funções injetadas).
- [ ] Telas mínimas: lista, criar, excluir (com papel `MEMBER` e `ADMIN_ROLE` mostrando o `PermissionDenied`), troca de tenant.
- [ ] Tratar `Unauthenticated` (uma vez só) e `PermissionDenied` com mensagens da aplicação (i18n), **sem** exibir `rawMessage` do servidor.
- [ ] Documentar como obter um token de desenvolvimento (o exemplo usa verificadores estáticos; deixar isso explícito no README).

#### H4.4: L2, teste de navegador (M a L, browser)
Com **Playwright** (`@playwright/test`) em `examples/notes/web/e2e/`.
- [ ] Subir o servidor Rust e o Vite (`webServer` no `playwright.config.ts`), esperar o health check (`grpc.health.v1`).
- [ ] Cenários:
  1. Criar, listar e excluir nota como `ADMIN_ROLE`.
  2. `MEMBER` tenta excluir ⇒ UI mostra erro de permissão.
  3. Dois contextos de navegador (`acme/prod` e `acme/dev`): um **não** vê a nota do outro.
  4. Token inválido ⇒ `onUnauthenticated` dispara **uma vez** mesmo com várias chamadas simultâneas.
  5. Inspecionar `page.on('response')`: **nenhuma** resposta contém `x-vexrs-source-details-bin`.
  6. Criação repetida (duplo clique) ⇒ uma só nota (idempotência) e `x-vexrs-idempotent-replay` na segunda.
  7. Origem não permitida (abrir a página em outra porta) ⇒ falha de CORS.
- [ ] Guardar *traces* e capturas de tela como artefatos em caso de falha.

#### H4.5: CI de ponta a ponta (M)
- [ ] Job `e2e` (ver §8.3): Postgres como serviço, `cargo build -p notes-server`, `pnpm install`, `pnpm exec playwright install --with-deps chromium`, `pnpm exec playwright test`.
- [ ] O job roda em `pull_request` para `main` e em *push* na `main`; pode ser opcional no primeiro PR e **obrigatório** depois de estável.

### 5.4 Critério de pronto da frente H4
H4.1 e H4.2 offline concluídos; H4.3 a H4.5 concluídos com o navegador rodando no CI; README sem a ressalva "teste ponta a ponta em navegador real pendente".

---

## 6. H5: MSRV e matriz de CI

### 6.1 Situação atual (verificada na leitura)

- `Cargo.toml` da raiz: `rust-version = "1.75"`, `edition = "2021"`.
- `rust-toolchain.toml`: `channel = "stable"`.
- `Cargo.lock` resolve, entre outras: `tonic 0.14.6`, `tokio 1.54.1`, `hyper 1.12.0`, `h2 0.4.20`, `axum 0.8.9`, `tower-http 0.6.11`,
  `prost 0.14.6`, `http 1.5.0`, `regex 1.12.4`, `indexmap 2.14.2`.
- O CI (`.github/workflows/ci.yml`) roda **só em `ubuntu-latest` e Rust `stable`**. Não há MSRV, nem macOS/Windows, nem `--locked`.
- **Incerteza:** não sei qual MSRV essas dependências exigem. Pode ser maior que 1.75. **A tarefa H5.1 existe para medir.**

### 6.2 Tarefas

#### H5.1: medir o MSRV real (S, `crates.io`)
- [ ] Opção A (mais simples): `rustup toolchain install 1.75.0 && cargo +1.75.0 check --workspace --locked --all-targets`.
      Se falhar, a mensagem do `cargo` diz qual dependência exige versão maior.
- [ ] Opção B: `cargo install cargo-msrv` e `cargo msrv find` **por crate** (o workspace tem vários; o MSRV do workspace é o **maior**).
- [ ] Registrar numa tabela `crate → MSRV` em `docs/msrv.md`.

#### H5.2: decidir a política (S)
- [x] **ADR-029:** MSRV pelo mínimo medido das dependências com `--locked`, subindo apenas em versão menor com nota no `CHANGELOG.md`.
- [ ] Ajustar `rust-version` do `Cargo.toml` para o valor **medido**. (O `cargo` impede compilar com toolchain mais antigo
      que `rust-version`, então o valor errado é um erro de usabilidade, não só de documentação.)
- [ ] Documentar no `README.md` e no `CONTRIBUTING.md` após medição (H5.1).

#### H5.3: job de MSRV no CI (S)
Ver §8.1. O job usa **a versão medida**, com `--locked`.

#### H5.4: matriz de sistemas operacionais e canais (S a M)
- [x] Matriz `ubuntu-latest`, `macos-latest`, `windows-latest` para `cargo test --workspace --locked` (no `.github/workflows/ci.yml`).
- [x] `stable` obrigatório; `beta` com `continue-on-error: true` para avisar cedo.
- [x] `.gitattributes` com `* text=auto eol=lf` para evitar `rustfmt --check` falhar por CRLF.
- [x] Corrigir testes que dependam de separador de caminho ou de `protoc` no `PATH` (usar `PROTOC`).

#### H5.5: higiene de dependências (S a M, `crates.io`)
- [x] `cargo-deny` com `deny.toml`: `advisories` (vulnerabilidades), `licenses` (permitir `MIT`, `Apache-2.0`, `BSD-*`, `ISC`, `Unicode-*`;
      recusar o resto até decidir), `bans` (duplicatas problemáticas), `sources` (só `crates.io`).
- [x] `cargo audit` ou o próprio `cargo deny` no `.github/workflows/ci.yml`.
- [x] Dependabot (`.github/dependabot.yml`) para Cargo, npm e GitHub Actions.
- [x] `--locked` em todos os comandos do CI e `pnpm install --frozen-lockfile`.

#### H5.6: qualidade de documentação (S)
- [x] `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` no CI.
- [x] `cargo test --doc --workspace --locked` no CI.
- [x] Verificador de links Markdown (`lycheeverse/lychee-action`) no CI para `README*` e `docs/`.

### 6.3 Critério de pronto da frente H5
MSRV medido, documentado e testado em CI; matriz de SO verde; `cargo deny` no CI.

---

## 7. Achados extras (além dos cinco pedidos)

Encontrados na leitura. Cada um aponta para a tarefa que o resolve.

| ID | Achado | Onde | Tarefa |
|---|---|---|---|
| **E1** | Tipo de requisição não resolvido vira lista vazia ⇒ I7 não roda (falha aberta) | `vexrs-build`, `policy_model_from_descriptor_bytes` | **H2.1** |
| **E2** | `JobKeyRing` deriva `Debug` e `Clone` com bytes da chave | `vexrs-outbox/src/job.rs` | **H1.3** |
| **E3** | `allow_origin(Any)` no servidor de exemplo | `examples/notes/server/src/lib.rs` | **H4.2** |
| **E4** | I7 só enxerga campos de nível superior | `vexrs-policy` + `vexrs-build` | ADR-026 (§3.4) |
| **E5** | Streaming sem regra definida (idempotência, rate limit) | decoder + `vexrs-server` | ADR-026, invariante **I13** proposta |
| **E6** | Documentação em quatro lugares (README, Whitepaper de ~1.450 linhas, SPEC histórica, ADRs): risco de divergir | `docs/` | **H6** abaixo |

### H6 (opcional, S): reduzir o custo de adoção
O avaliador externo apontou custo de adoção como risco. Antes de qualquer divulgação:
- [x] `docs/QUICKSTART.md` de **uma página**: pré-requisitos, `vexrs new app`, preencher a política, `vexrs check`, subir, chamar.
      *(Falta apenas cronometrar o fluxo com alguém de fora do time.)*
- [x] Garantir que o `README.md` aponte para o Quickstart **antes** do Whitepaper.
- [ ] Gerar tabelas de status (`O que existe`) a partir de uma única fonte, ou aceitar que só o `README.md` é normativo para status
      e o resto aponta para ele.

---

## 8. Trechos prontos para o CI

### 8.1 Job de MSRV

```yaml
  msrv:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@master
        with:
          toolchain: "1.75.0"   # SUBSTITUIR pelo valor medido em H5.1
      - uses: arduino/setup-protoc@v3
      - uses: Swatinem/rust-cache@v2
      - run: cargo check --workspace --locked --all-targets
```

### 8.2 Postgres como serviço (H3)

```yaml
  postgres:
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:16
        env:
          POSTGRES_PASSWORD: postgres
          POSTGRES_DB: vexrs
        ports: ["5432:5432"]
        options: >-
          --health-cmd "pg_isready -U postgres"
          --health-interval 5s
          --health-timeout 5s
          --health-retries 10
    env:
      DATABASE_URL: postgres://postgres:postgres@localhost:5432/vexrs
      VEXRS_REQUIRE_PG: "1"
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - uses: arduino/setup-protoc@v3
      - uses: Swatinem/rust-cache@v2
      - run: cargo test --workspace --locked
```

### 8.3 Ponta a ponta com navegador (H4)

```yaml
  e2e:
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:16
        env: { POSTGRES_PASSWORD: postgres, POSTGRES_DB: vexrs }
        ports: ["5432:5432"]
        options: >-
          --health-cmd "pg_isready -U postgres"
          --health-interval 5s --health-timeout 5s --health-retries 10
    env:
      DATABASE_URL: postgres://postgres:postgres@localhost:5432/vexrs
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - uses: arduino/setup-protoc@v3
      - uses: bufbuild/buf-setup-action@v1
      - uses: pnpm/action-setup@v4
      - uses: actions/setup-node@v4
        with: { node-version: 22, cache: pnpm }
      - run: pnpm install --frozen-lockfile
      - run: buf generate --path examples/notes/proto
      - run: cargo build -p notes-server --locked
      - run: pnpm --dir examples/notes/web exec playwright install --with-deps chromium
      - run: pnpm --dir examples/notes/web exec playwright test
      - uses: actions/upload-artifact@v4
        if: failure()
        with:
          name: playwright-traces
          path: examples/notes/web/test-results
```

### 8.4 Matriz de sistemas (H5.4)

```yaml
  rust:
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, macos-latest, windows-latest]
        toolchain: [stable]
        include:
          - os: ubuntu-latest
            toolchain: beta
            experimental: true
    runs-on: ${{ matrix.os }}
    continue-on-error: ${{ matrix.experimental || false }}
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@master
        with: { toolchain: "${{ matrix.toolchain }}", components: "rustfmt, clippy" }
      - uses: arduino/setup-protoc@v3
      - uses: Swatinem/rust-cache@v2
      - run: cargo fmt --all -- --check
      - run: cargo clippy --workspace --all-targets --locked -- -D warnings
      - run: cargo test --workspace --locked
```

---

## 9. Definição de pronto global e acompanhamento

### 9.1 Checklist de PR (copiar para o template de PR)

- [ ] Teste escrito **antes** e visto falhando quando se trata de correção de segurança.
- [ ] `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`.
- [ ] `pnpm -r typecheck && pnpm -r test && pnpm -r build` (quando tocar em TypeScript).
- [ ] `vexrs check --report` verde no repositório.
- [ ] ADR criado ou atualizado quando houve decisão.
- [ ] `README.md`, `CLAUDE.md` e a tabela abaixo atualizados.
- [ ] Todos os commits com `Signed-off-by`.
- [ ] Nenhum segredo, nenhum `unwrap()` novo em caminho de requisição, nenhum `#[allow]` amplo.

### 9.2 Gates para publicar a `v1.0` (`publish = true`)

Não publicar nada em `crates.io` ou `npm` antes de:

- [ ] **H1** concluída (sem criptografia própria; chave sem vazamento; replay tratado ou documentado).
- [ ] **E1/H2.1** corrigida e **H2.2/H2.3** com a matriz e o teste de entrada hostil.
- [ ] **H3** com a suíte adversarial passando no CI com Postgres real.
- [ ] **H4.1, H4.2 e H4.4** com chamada real por TCP e por navegador.
- [ ] **H5** com MSRV medido e testado.
- [ ] Registro da extensão Protobuf (ADR-009) e decisão sobre os números `50100` a `50102`.
- [ ] Um **segundo projeto de prova**, diferente do `notes`, usando o framework (para validar que não está enviesado pelo exemplo).
- [ ] Revisão de segurança externa do `gate.rs` (1.400 linhas, é onde mora a decisão de acesso).

### 9.3 Tabela de progresso (atualize a cada PR)

| Tarefa | Responsável | Estado | PR | Observações |
|---|---|---|---|---|
| H1.0 aviso experimental | | ☑ | | `job.rs`, `README*`, `Whitepaper*`, `CLAUDE.md` |
| E1 / H2.1 falha aberta em I7 | | ☑ | | `UnresolvedRequestType` + teste fechado |
| H1.1 vetores e propriedades | | ☑ | | FIPS 180-4, RFC 4231 (1..7), bit-flip, canonicalização, rotação |
| H1.3 `SecretBytes` / sem `Debug` | | ☑ | | `Debug` redigido + `Drop` zera (falta `zeroize` em H1.2) |
| H2.2 matriz de fixtures | | ☑ | | 15 fixtures `.proto` + `matrix.rs` verdes + ADR-026 (I13, `scan_depth`, rejeitar sem `package` e `proto2`) |
| H2.3 entrada hostil / fuzz | | ☑ | | Prefixos/mutações + P4 `u64` + P5 limite 32 (fuzz nightly opcional) |
| H5.1 medir MSRV | | ☐ | | Aguarda toolchain `1.75.0` e `crates.io` (`docs/msrv.md` criado) |
| H1.2 troca para RustCrypto | | ☐ | | precisa de `crates.io` |
| H1.4 replay | | ☑ | | ADR-025 + envelope `v2` (14 campos) + `job_id` 128-bit + `ReplayGuard` |
| H1.5 limites e relógio | | ☑ | | `MAX_ENVELOPE_LEN`, `max_ttl`, `clock_skew`, chave >= 32 bytes |
| H1.6 revogação geral | | ☑ | | `is_actor_revoked` para `User`/`ApiKey`/`ResourceHolder` |
| H1.7 doc de ameaça | | 🚧 | | `docs/spec/jobcontext.md` criado; aviso H1.0 permanece até H1.2 |
| H2.4 `protoc` (versão/erro) | | ☑ | | `check_protoc_version` (`>= 3.15`), ADR-027 e pré-requisitos por SO no `README`/`QUICKSTART` |
| H2.5 `prost-reflect` diferencial | | ☐ | | opcional (`crates.io`) |
| H3.1 ADR driver | | ☑ | | ADR-028 (`vexrs-store-postgres` com `sqlx`) |
| H3.2 Postgres dev/CI | | ☐ | | |
| H3.3 adaptador `set_config` | | ☐ | | |
| H3.4 esquema e política | | ☐ | | |
| H3.5 papel seguro + `verify_role_is_safe` | | ☐ | | |
| H3.6 suíte adversarial | | ☐ | | |
| H3.7 exemplo sobre Postgres | | ☐ | | |
| H3.8 doc RLS | | ☑ | | `docs/spec/rls.md` criado |
| H4.1 TCP real | | ☑ | | HTTP/2 gRPC + HTTP/1.1 gRPC-Web + OPTIONS + negativos por fio |
| H4.2 CORS por allowlist | | ☑ | | `VEXRS_ALLOWED_ORIGINS` (padrão vazio = negar por padrão) |
| H4.3 app web | | ☐ | | requer `buf` |
| H4.4 Playwright | | ☐ | | |
| H4.5 CI e2e | | ☐ | | |
| H5.2 política de MSRV | | 🚧 | | ADR-029 aceito; `rust-version` aguarda medição H5.1 |
| H5.3 job MSRV | | ☐ | | aguarda H5.1 |
| H5.4 matriz de SO | | ☑ | | `.gitattributes` + matriz `ubuntu`/`macos`/`windows` + `beta` no `ci.yml` |
| H5.5 `cargo-deny`/Dependabot | | ☑ | | `deny.toml` + `.github/dependabot.yml` + `--locked` no `ci.yml` |
| H5.6 `cargo doc` e links | | ☑ | | `cargo doc -D warnings`, `--doc` e `lychee` no `ci.yml` |
| H6 Quickstart | | 🚧 | | `docs/QUICKSTART.md` criado e linkado no `README`; falta medição externa |

---

## 10. O que **não** fazer durante este plano

- Não adicionar crates, features ou camadas novas ao framework.
- Não reescrever o `gate.rs`: ele tem testes; mexa só com teste novo que falha primeiro.
- Não "consertar" o decoder manual com mais código antes de ter a matriz H2.2 e o diferencial H2.5: sem oráculo, você só troca bugs.
- Não confiar em benchmarks de memória (`gate_bench.rs`) para decisões de desempenho: eles medem o portão sem I/O.
- Não publicar números de desempenho nem a palavra "produção" em nenhum material antes dos gates do §9.2.

---

## 11. Perguntas em aberto (para o time decidir cedo)

1. `JobContext` precisa mesmo existir na `v1.0`, ou entra como experimental em `v1.1`? (Reduz o risco de H1.)
2. Qual driver Postgres (`sqlx` ou `tokio-postgres`) e qual versão mínima de Postgres será suportada?
3. O Vexrs vai exigir `protoc` instalado ou vai embutir um (`protoc-bin-vendored`)?
4. Streaming entra na `v1.0` ou é explicitamente **não suportado** (e rejeitado pelo `vexrs check`)?
5. A I7 vai olhar mensagens aninhadas?
6. Quem é o revisor de segurança externo do `gate.rs`?
