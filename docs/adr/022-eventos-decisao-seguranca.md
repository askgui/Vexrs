# ADR 022: Eventos estruturados de decisão de segurança

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
Quando uma chamada é negada pelo portão, descobrir a causa real sem vazar o motivo para o cliente exige um canal estruturado separado de auditoria.

## Alternativas
1. Apenas logs de texto ad-hoc.
2. Trait `SecurityEventSink` emitindo `SecurityEvent` com `reason_code` interno estável, `allow` desligado por padrão, `deny` com amostragem anti-flood e proibição absoluta de segredos.

## Decisão
Adotar a alternativa **2** (spec §7.12): `VexrsGateLayer` emite eventos para `SecurityEventSink` (`TracingSecurityEventSink` por padrão; `SamplingSecurityEventSink` disponível para limitar rajadas idênticas de `Deny`), carregando apenas IDs opacos (`actor_id`, `tenant_id`, `reason_code`), nunca credenciais ou payload.

## Consequências
- Clientes recebem códigos públicos mínimos (`Unauthenticated`/`PermissionDenied`/`NotFound`) enquanto operadores inspecionam `reason_code` no sink interno e em `TestApp::security_events()`.
- Garantia de ausência de segredos testada automaticamente na suíte de segurança.
