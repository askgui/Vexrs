//! Análise prévia (preflight) da configuração **contra a política** do Vexrs.
//!
//! Antes de gerar uma única requisição, cruza jornadas e personas com o `PolicyModel`:
//! método existe, é unário, papel/credencial/escopo são compatíveis, o corpo não carrega
//! identidade, e o rate limit declarado não vai mascarar a medição de capacidade.

use std::collections::BTreeMap;

use serde_json::Value;
use vexrs_policy::{
    effective_scope, ApiKeyAccess, Auth, MethodInfo, MinRole, PolicyModel, RateKey, Scope,
    ServiceInfo, Surface,
};

use crate::code::Code;
use crate::config::{split_method, Config, CredKind, Idempotency};

#[derive(Debug, Default, Clone)]
pub struct PlanReport {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
    /// Taxa por usuário virtual (req/s) de cada método, na mistura configurada.
    pub rates: Vec<MethodRate>,
}

#[derive(Debug, Clone)]
pub struct MethodRate {
    pub method: String,
    pub per_user_rps: f64,
    pub at_users_rps: f64,
    pub limit: Option<String>,
}

impl PlanReport {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }
}

fn find_method<'a>(
    model: &'a PolicyModel,
    full: &str,
) -> Option<(&'a ServiceInfo, &'a MethodInfo)> {
    let (svc, name) = split_method(full).ok()?;
    model
        .services
        .iter()
        .find(|s| s.full_name() == svc)
        .and_then(|s| s.methods.iter().find(|m| m.name == name).map(|m| (s, m)))
}

fn min_role_rank(r: MinRole) -> u8 {
    match r {
        MinRole::Unspecified => 0,
        MinRole::Member => 1,
        MinRole::AdminRole => 2,
        MinRole::PlatformAdmin => 3,
    }
}

const IDENTITY_FIELDS: [&str; 6] = [
    "tenant_id",
    "organization_id",
    "user_id",
    "tenantId",
    "organizationId",
    "userId",
];

fn identity_fields_in(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(o) => {
            for (k, x) in o {
                if IDENTITY_FIELDS.contains(&k.as_str()) {
                    out.push(k.clone());
                }
                identity_fields_in(x, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| identity_fields_in(x, out)),
        _ => {}
    }
}

fn tenant_of(context: &Option<String>) -> Option<&str> {
    context
        .as_deref()
        .and_then(|c| c.split_once('/'))
        .map(|(_, t)| t)
}

/// Quantos VUs da persona `i` entre `users` totais (mesma regra de `Prepared::persona_for`).
fn users_of_persona(weights: &[u32], i: usize, users: u32) -> f64 {
    let total: u64 = weights.iter().map(|&w| w as u64).sum();
    if total == 0 {
        return 0.0;
    }
    users as f64 * weights[i] as f64 / total as f64
}

/// Descobre o descritor de arquivos abertos permitido (Linux). `None` em outros sistemas.
pub fn open_files_soft_limit() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/limits").ok()?;
    let line = text.lines().find(|l| l.starts_with("Max open files"))?;
    let soft = line.split_whitespace().nth(3)?;
    if soft == "unlimited" {
        Some(u64::MAX)
    } else {
        soft.parse().ok()
    }
}

pub fn analyze(cfg: &Config, model: &PolicyModel, users: u32) -> PlanReport {
    let mut r = PlanReport::default();
    let weights: Vec<u32> = cfg.personas.iter().map(|p| p.weight).collect();

    // Contagem esperada por método, por persona: (chamadas por jornada × P(jornada)) e tempo médio.
    let mut per_persona_method: Vec<BTreeMap<String, f64>> =
        vec![BTreeMap::new(); cfg.personas.len()];
    let mut per_persona_time: Vec<f64> = vec![0.0; cfg.personas.len()];

    for (pi, persona) in cfg.personas.iter().enumerate() {
        let allowed: Vec<_> = cfg
            .journeys
            .iter()
            .filter(|j| j.persona.as_deref().is_none_or(|o| o == persona.name))
            .collect();
        let wsum: f64 = allowed.iter().map(|j| j.weight as f64).sum();
        if wsum == 0.0 {
            continue;
        }
        let mut mean_duration = 0.0;
        for j in &allowed {
            let p = j.weight as f64 / wsum;
            let think = (j.think_ms[0] + j.think_ms[1]) as f64 / 2.0 / 1000.0;
            mean_duration += p * think * j.steps.len() as f64;
            for s in &j.steps {
                let calls = if s.idempotency == Idempotency::Replay {
                    2.0
                } else {
                    1.0
                };
                *per_persona_method[pi]
                    .entry(s.method.clone())
                    .or_insert(0.0) += p * calls;
            }
        }
        per_persona_time[pi] = mean_duration;
    }

    // Validações por passo.
    for j in &cfg.journeys {
        for s in &j.steps {
            let Some((svc, m)) = find_method(model, &s.method) else {
                r.errors.push(format!(
                    "jornada `{}`: método `{}` não existe na política/descriptor",
                    j.name, s.method
                ));
                continue;
            };
            if m.client_streaming || m.server_streaming {
                r.errors.push(format!(
                    "jornada `{}`: `{}` usa streaming (não suportado)",
                    j.name, s.method
                ));
            }
            let Some(pol) = &m.policy else {
                r.errors.push(format!(
                    "jornada `{}`: `{}` não tem política declarada (o servidor negaria por padrão)",
                    j.name, s.method
                ));
                continue;
            };
            let surface = svc
                .policy
                .as_ref()
                .map(|p| p.surface)
                .unwrap_or(Surface::Unspecified);
            if surface == Surface::Internal {
                r.errors.push(format!(
                    "jornada `{}`: `{}` está na superfície INTERNAL (credencial de serviço não suportada)",
                    j.name, s.method
                ));
            }
            if !pol.read_only && !cfg.safety.allow_writes {
                r.errors.push(format!(
                    "jornada `{}`: `{}` não é read_only; habilite `[safety] allow_writes = true` para executá-lo",
                    j.name, s.method
                ));
            }
            if pol.idempotent && s.idempotency == Idempotency::None {
                r.warnings.push(format!(
                    "jornada `{}`: `{}` é idempotente na política, mas o passo não envia `idempotency-key` (use `idempotency = \"unique\"` ou `\"replay\"`)",
                    j.name, s.method
                ));
            }
            if !pol.idempotent && s.idempotency != Idempotency::None {
                r.warnings.push(format!(
                    "jornada `{}`: `{}` não é idempotente na política; a `idempotency-key` será ignorada",
                    j.name, s.method
                ));
            }
            let mut idents = Vec::new();
            identity_fields_in(&s.body, &mut idents);
            if !idents.is_empty() {
                r.errors.push(format!(
                    "jornada `{}`: o corpo de `{}` carrega identidade ({}). Regra do Vexrs: tenant, organização e usuário vêm do contexto/credencial, nunca do corpo",
                    j.name,
                    s.method,
                    idents.join(", ")
                ));
            }

            let personas: Vec<_> = cfg
                .personas
                .iter()
                .filter(|p| j.persona.as_deref().is_none_or(|o| o == p.name))
                .collect();
            for p in personas {
                let expects_ok = s.expect == Code::Ok;
                if pol.auth == Auth::Required && p.kind == CredKind::Anonymous && expects_ok {
                    r.errors.push(format!(
                        "jornada `{}`: `{}` exige autenticação e a persona `{}` é anônima (use `expect = \"Unauthenticated\"` para uma sonda)",
                        j.name, s.method, p.name
                    ));
                }
                if p.kind == CredKind::ApiKey && pol.api_key == ApiKeyAccess::Denied && expects_ok {
                    r.errors.push(format!(
                        "jornada `{}`: `{}` nega api_key e a persona `{}` usa api_key",
                        j.name, s.method, p.name
                    ));
                }
                if expects_ok
                    && p.kind != CredKind::Anonymous
                    && p.kind != CredKind::ApiKey
                    && p.role.rank() < min_role_rank(pol.min_role)
                {
                    r.errors.push(format!(
                        "jornada `{}`: `{}` exige {} e a persona `{}` declara {:?} (se for uma sonda de negação, use `expect = \"PermissionDenied\"`)",
                        j.name,
                        s.method,
                        pol.min_role.as_str(),
                        p.name,
                        p.role
                    ));
                }
                let scope = effective_scope(pol, svc.policy.as_ref());
                match scope {
                    Scope::Tenant | Scope::Resource => {
                        if p.kind != CredKind::Anonymous
                            && tenant_of(&p.context).is_none_or(str::is_empty)
                        {
                            r.warnings.push(format!(
                                "jornada `{}`: `{}` tem escopo {} e a persona `{}` não declara `context = \"<org>/<tenant>\"`",
                                j.name,
                                s.method,
                                scope.as_str(),
                                p.name
                            ));
                        }
                    }
                    Scope::Organization if p.kind != CredKind::Anonymous && p.context.is_none() => {
                        r.warnings.push(format!(
                            "jornada `{}`: `{}` tem escopo ORGANIZATION e a persona `{}` não declara `context`",
                            j.name, s.method, p.name
                        ));
                    }
                    _ => {}
                }
            }
        }
    }

    // Taxas por usuário × limites de rate declarados na política.
    let mut all_methods: BTreeMap<String, f64> = BTreeMap::new();
    let wtotal: f64 = weights.iter().map(|&w| w as f64).sum::<f64>().max(1.0);
    for (pi, counts) in per_persona_method.iter().enumerate() {
        if per_persona_time[pi] <= 0.0 {
            continue;
        }
        for (m, c) in counts {
            let rate = c / per_persona_time[pi];
            *all_methods.entry(m.clone()).or_insert(0.0) += rate * weights[pi] as f64 / wtotal;
        }
    }
    for (method, per_user) in &all_methods {
        let limit = find_method(model, method)
            .and_then(|(_, m)| m.policy.as_ref())
            .and_then(|p| p.rate.as_ref());
        let limit_text = limit.map(|l| {
            format!(
                "{}/{}s {}",
                l.requests,
                l.per_seconds,
                match l.key {
                    RateKey::ByIp => "por IP",
                    RateKey::ByActor => "por ator",
                    RateKey::ByTenant => "por tenant",
                    RateKey::Unspecified => "(chave não especificada)",
                }
            )
        });
        r.rates.push(MethodRate {
            method: method.clone(),
            per_user_rps: *per_user,
            at_users_rps: per_user * users as f64,
            limit: limit_text,
        });

        let Some(l) = limit else { continue };
        if l.per_seconds == 0 {
            continue;
        }
        let cap = l.requests as f64 / l.per_seconds as f64;
        match l.key {
            RateKey::ByIp => {
                let total = per_user * users as f64;
                if total > cap {
                    let sat = (cap / per_user).floor();
                    let when = if sat < 1.0 {
                        "mesmo com 1 usuário o limite já é excedido".to_string()
                    } else {
                        format!("acima de ~{sat:.0} usuários você passa a medir o limite de taxa")
                    };
                    r.warnings.push(format!(
                        "`{method}`: rate limit {}/{}s por IP. Todos os usuários saem do mesmo IP: {when}, não a capacidade ({total:.1} req/s previstos para {users} usuários)",
                        l.requests, l.per_seconds
                    ));
                }
            }
            RateKey::ByActor => {
                for (pi, p) in cfg.personas.iter().enumerate() {
                    let c = per_persona_method[pi].get(method).copied().unwrap_or(0.0);
                    if per_persona_time[pi] <= 0.0 || c == 0.0 {
                        continue;
                    }
                    let rate = c / per_persona_time[pi] * users_of_persona(&weights, pi, users);
                    if rate > cap {
                        r.warnings.push(format!(
                            "`{method}`: rate limit {}/{}s por ator. A persona `{}` concentra ~{:.1} usuários em um único ator ({rate:.1} req/s > {cap:.1}). Use mais personas ou reduza o peso",
                            l.requests,
                            l.per_seconds,
                            p.name,
                            users_of_persona(&weights, pi, users)
                        ));
                    }
                }
            }
            RateKey::ByTenant => {
                let mut by_tenant: BTreeMap<String, f64> = BTreeMap::new();
                for (pi, p) in cfg.personas.iter().enumerate() {
                    let c = per_persona_method[pi].get(method).copied().unwrap_or(0.0);
                    if per_persona_time[pi] <= 0.0 || c == 0.0 {
                        continue;
                    }
                    let rate = c / per_persona_time[pi] * users_of_persona(&weights, pi, users);
                    let key = p.context.clone().unwrap_or_default();
                    *by_tenant.entry(key).or_insert(0.0) += rate;
                }
                for (tenant, rate) in by_tenant {
                    if rate > cap {
                        r.warnings.push(format!(
                            "`{method}`: rate limit {}/{}s por tenant. O contexto `{tenant}` recebe ~{rate:.1} req/s (> {cap:.1}); distribua entre tenants",
                            l.requests, l.per_seconds
                        ));
                    }
                }
            }
            RateKey::Unspecified => {}
        }
    }

    // Recursos do gerador.
    if let Some(limit) = open_files_soft_limit() {
        let needed = users as u64 + 64;
        if limit < needed {
            r.warnings.push(format!(
                "limite de arquivos abertos do processo é {limit}, e {users} usuários precisam de ~{needed} conexões. Aumente com `ulimit -n {}` antes de rodar",
                needed.next_power_of_two()
            ));
        }
    }

    let writes = cfg
        .journeys
        .iter()
        .flat_map(|j| j.steps.iter())
        .filter(|s| {
            find_method(model, &s.method)
                .and_then(|(_, m)| m.policy.as_ref())
                .is_some_and(|p| !p.read_only)
        })
        .count();
    r.notes.push(format!(
        "{} persona(s), {} jornada(s), {} passo(s) de escrita",
        cfg.personas.len(),
        cfg.journeys.len(),
        writes
    ));
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use vexrs_policy::{ApiKeyAccess, Auth, MethodPolicy, RateLimit, ServicePolicy, Surface};

    fn model(rate: Option<RateLimit>, idempotent: bool, read_only: bool) -> PolicyModel {
        PolicyModel {
            schema_version: PolicyModel::default().schema_version,
            services: vec![ServiceInfo {
                package: "t.v1".into(),
                name: "Svc".into(),
                policy: Some(ServicePolicy {
                    surface: Surface::Api,
                    default_scope: Scope::Tenant,
                    ..Default::default()
                }),
                methods: vec![MethodInfo {
                    name: "Get".into(),
                    policy: Some(MethodPolicy {
                        auth: Auth::Required,
                        scope: Scope::Tenant,
                        min_role: MinRole::AdminRole,
                        api_key: ApiKeyAccess::Denied,
                        idempotent,
                        rate,
                        read_only,
                        engine: None,
                    }),
                    ..Default::default()
                }],
            }],
        }
    }

    fn cfg(extra_persona: &str, step_extra: &str, users: u32) -> Config {
        Config::parse(&format!(
            r#"
[target]
url = "http://127.0.0.1:1"
[safety]
allow_writes = true
[load]
users = {users}
[[persona]]
name = "p"
kind = "bearer_hs256_test"
secret_env = "X"
subject = "s"
context = "org/ten"
{extra_persona}
[[journey]]
name = "j"
think_ms = [1000, 1000]
[[journey.step]]
method = "t.v1.Svc/Get"
{step_extra}
"#
        ))
        .expect("cfg")
    }

    #[test]
    fn role_below_min_role_is_an_error_unless_the_step_expects_denial() {
        let m = model(None, false, true);
        let r = analyze(&cfg("role = \"MEMBER\"", "", 1), &m, 1);
        assert!(
            r.errors.iter().any(|e| e.contains("ADMIN_ROLE")),
            "{:?}",
            r.errors
        );
        let r = analyze(
            &cfg("role = \"MEMBER\"", "expect = \"PermissionDenied\"", 1),
            &m,
            1,
        );
        assert!(r.errors.is_empty(), "{:?}", r.errors);
    }

    #[test]
    fn api_key_persona_on_denied_method_is_an_error() {
        let m = model(None, false, true);
        let c = cfg("role = \"ADMIN_ROLE\"", "", 1);
        let mut c = c;
        c.personas[0].kind = CredKind::ApiKey;
        c.personas[0].token_env = Some("T".into());
        let r = analyze(&c, &m, 1);
        assert!(
            r.errors.iter().any(|e| e.contains("api_key")),
            "{:?}",
            r.errors
        );
    }

    #[test]
    fn unknown_method_and_missing_policy_are_errors() {
        let m = model(None, false, true);
        let mut c = cfg("role = \"ADMIN_ROLE\"", "", 1);
        c.journeys[0].steps[0].method = "t.v1.Svc/Nope".into();
        assert!(analyze(&c, &m, 1)
            .errors
            .iter()
            .any(|e| e.contains("não existe")));

        let mut m2 = model(None, false, true);
        m2.services[0].methods[0].policy = None;
        let c = cfg("role = \"ADMIN_ROLE\"", "", 1);
        assert!(analyze(&c, &m2, 1)
            .errors
            .iter()
            .any(|e| e.contains("sem política") || e.contains("não tem política")));
    }

    #[test]
    fn writes_need_the_safety_switch() {
        let m = model(None, false, false);
        let mut c = cfg("role = \"ADMIN_ROLE\"", "", 1);
        c.safety.allow_writes = false;
        assert!(analyze(&c, &m, 1)
            .errors
            .iter()
            .any(|e| e.contains("allow_writes")));
    }

    #[test]
    fn identity_in_body_is_rejected() {
        let m = model(None, false, true);
        let c = cfg(
            "role = \"ADMIN_ROLE\"",
            "body = { note = { tenant_id = \"x\" } }",
            1,
        );
        let r = analyze(&c, &m, 1);
        assert!(
            r.errors.iter().any(|e| e.contains("tenant_id")),
            "{:?}",
            r.errors
        );
    }

    #[test]
    fn idempotency_mismatches_warn() {
        let m = model(None, true, false);
        let r = analyze(&cfg("role = \"ADMIN_ROLE\"", "", 1), &m, 1);
        assert!(r.warnings.iter().any(|w| w.contains("idempotency-key")));
        let m = model(None, false, true);
        let r = analyze(
            &cfg("role = \"ADMIN_ROLE\"", "idempotency = \"unique\"", 1),
            &m,
            1,
        );
        assert!(r.warnings.iter().any(|w| w.contains("ignorada")));
    }

    #[test]
    fn by_ip_rate_limit_predicts_saturation_point() {
        // 1 req a cada 1s por usuário; limite 10/s por IP => satura acima de ~10 usuários.
        let m = model(
            Some(RateLimit {
                requests: 10,
                per_seconds: 1,
                key: RateKey::ByIp,
            }),
            false,
            true,
        );
        let c = cfg("role = \"ADMIN_ROLE\"", "", 50);
        let r = analyze(&c, &m, 50);
        let w = r
            .warnings
            .iter()
            .find(|w| w.contains("por IP"))
            .expect("aviso por IP");
        assert!(w.contains("~10 usuários"), "{w}");
        let tiny = model(
            Some(RateLimit {
                requests: 1,
                per_seconds: 60,
                key: RateKey::ByIp,
            }),
            false,
            true,
        );
        let r2 = analyze(&cfg("role = \"ADMIN_ROLE\"", "", 3), &tiny, 3);
        assert!(
            r2.warnings
                .iter()
                .any(|w| w.contains("mesmo com 1 usuário")),
            "{:?}",
            r2.warnings
        );
        let low = analyze(&cfg("role = \"ADMIN_ROLE\"", "", 5), &m, 5);
        assert!(!low.warnings.iter().any(|w| w.contains("por IP")));
        assert!((r.rates[0].per_user_rps - 1.0).abs() < 1e-9);
        assert!((r.rates[0].at_users_rps - 50.0).abs() < 1e-9);
    }

    #[test]
    fn by_actor_rate_limit_flags_concentrated_persona() {
        let m = model(
            Some(RateLimit {
                requests: 5,
                per_seconds: 1,
                key: RateKey::ByActor,
            }),
            false,
            true,
        );
        let r = analyze(&cfg("role = \"ADMIN_ROLE\"", "", 20), &m, 20);
        assert!(
            r.warnings.iter().any(|w| w.contains("por ator")),
            "{:?}",
            r.warnings
        );
    }

    #[test]
    fn replay_steps_count_twice_in_the_rate() {
        let m = model(None, true, false);
        let c = cfg("role = \"ADMIN_ROLE\"", "idempotency = \"replay\"", 1);
        let r = analyze(&c, &m, 1);
        assert!(
            (r.rates[0].per_user_rps - 2.0).abs() < 1e-9,
            "{:?}",
            r.rates
        );
    }
}
