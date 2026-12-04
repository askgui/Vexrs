# Contribuindo para o Vexrs

Obrigado pelo interesse em contribuir!

## Licença (`MIT OR Apache-2.0`)

Este projeto adota dupla licença **`MIT OR Apache-2.0`** (ADR-008). Ao enviar uma contribuição, você concorda que ela será distribuída sob essa mesma dupla licença.

## Certificado de Origem do Desenvolvedor (DCO)

Todo commit em pull requests precisa certificar a autoria da contribuição via **DCO 1.1** (https://developercertificate.org/), incluindo o trailer `Signed-off-by` com seu nome real e e-mail:

```bash
git commit -s -m "sua mensagem de commit"
```

Isso adiciona automaticamente:

```text
Signed-off-by: Seu Nome <seu@email.com>
```

Pull requests sem `Signed-off-by` em todos os commits são bloqueados na checagem do CI.

## Verificações obrigatórias antes do PR

Leia [`CONVENTIONS.md`](CONVENTIONS.md) e rode localmente:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -q -p vexrs-cli -- check --report
pnpm -r typecheck && pnpm -r test && pnpm -r build
buf lint
```
