# Política de Segurança

## Estado atual

Este repositório está em **pré-lançamento (`v0.x`, `publish = false`)** executando o plano de endurecimento em [`docs/HARDENING.md`](docs/HARDENING.md).

- **Não use o módulo `JobContext` (`crates/vexrs-outbox/src/job.rs`) em produção** enquanto a tarefa H1.2 (substituição das primitivas próprias SHA-256/HMAC por `sha2`/`hmac`/`zeroize`) não estiver concluída.
- **Não use `examples/notes/server` em produção:** seus autenticadores (`DemoBearerAuth`, `DemoApiKeyAuth`) aceitam tokens estáticos de demonstração.

## Reportando uma vulnerabilidade

**Não abra uma issue pública** para vulnerabilidades de segurança.

Envie um relato privado via **GitHub Security Advisories** deste repositório (`Security` -> `Report a vulnerability`) ou entre em contato diretamente com os mantenedores incluindo:

1. Descrição da falha e impacto (escalação de privilégio, vazamento entre tenants, bypass de política, vazamento de segredo).
2. Passos mínimos de reprodução ou teste de falha.
3. Versão/commit afetado.

## Princípios de projeto verificáveis

- Falha fechada por padrão: valores `UNSPECIFIED`, tipos ausentes e métodos sem política são erro de compilação/boot ou `PermissionDenied`.
- Acesso a recurso de outro tenant retorna `NotFound`, nunca `PermissionDenied`.
- Detalhes internos (`x-vexrs-source-details-bin`) e segredos (`SecretString`, `SecretBytes`) nunca são expostos ao cliente ou a logs.
