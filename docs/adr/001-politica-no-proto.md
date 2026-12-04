# ADR 001: Onde mora a política de acesso

- **Status:** aceita (validada na implementação de `vexrs-build` e `vexrs-server`)
- **Data:** 2026-12-04

## Problema
Contratos Protobuf garantem tipos e assinaturas entre cliente e servidor, mas não definem política de acesso (autenticação, papel mínimo, escopo, uso de API key, idempotência, rate limit). Se a política ficar em documentação ou middleware manual por handler, ela diverge do contrato e falha silenciosamente quando um método novo é esquecido.

## Alternativas
1. **Options customizadas no próprio arquivo `.proto`** (`google.protobuf.ServiceOptions`, `MethodOptions`, `FieldOptions`).
2. **Arquivo separado (ex.: TOML/YAML)** mapeando `pacote.Servico/Metodo` → política.

## Decisão
Declarar a política **no `.proto`** via extensões em `vexrs/policy/v1/policy.proto`:
- `vexrs.policy.v1.service` (`ServicePolicy`) em cada serviço;
- `vexrs.policy.v1.method` (`MethodPolicy`) em cada RPC;
- `vexrs.policy.v1.field` (`FieldPolicy`) para exceções `target` na regra I7.

## Consequências
- Política e contrato são revisados juntos no mesmo diff.
- Uma única fonte alimenta a tabela de política do servidor Rust (`vexrs-build` / `vexrs-server`), a CLI (`vexrs check` / `vexrs report`) e futuros metadados do cliente TypeScript.
- Todo enum da política começa com `*_UNSPECIFIED = 0` e qualquer valor `UNSPECIFIED` falha no build/boot (deny-by-default).
- Exige que o pipeline de build preserve extensões customizadas do descriptor (tratado nos ADRs 002 e 011).
