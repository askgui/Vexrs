//! Avaliação dos critérios, veredito e relatórios (JSON e Markdown).

use std::collections::BTreeMap;

use serde::Serialize;

use crate::config::{Config, Criteria, Mode};
use crate::stats::{Hist, LevelAcc};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Fail,
    /// O gerador de carga foi o gargalo (ou nada foi medido): o resultado não vale.
    Invalid,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Pass => "APROVADO",
            Status::Fail => "REPROVADO",
            Status::Invalid => "INVÁLIDO",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Latency {
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Outcomes {
    pub ok: u64,
    pub expected_denial: u64,
    pub shed: u64,
    pub contention: u64,
    pub unexpected: u64,
    pub transport: u64,
    pub timeout: u64,
    pub violations: u64,
    pub replay_hits: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MethodReport {
    pub method: String,
    pub requests: u64,
    pub rps: f64,
    pub latency_ms: Latency,
    pub errors: u64,
    pub shed: u64,
    pub violations: u64,
    pub unexpected_by_status: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LevelReport {
    pub users: u32,
    pub duration_secs: f64,
    pub requests: u64,
    pub rps: f64,
    pub latency_ms: Latency,
    pub error_rate: f64,
    pub outcomes: Outcomes,
    pub violations_by_kind: BTreeMap<String, u64>,
    pub violation_samples: Vec<String>,
    pub client_lag_p99_ms: f64,
    pub status: Status,
    pub reasons: Vec<String>,
    pub methods: Vec<MethodReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Break {
    pub users: u32,
    pub reasons: Vec<String>,
    pub suspect_method: Option<String>,
    pub hint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Verdict {
    pub status: Status,
    /// Maior número de usuários simultâneos que passou em todos os critérios (prefixo de níveis aprovados).
    pub validated_users: Option<u32>,
    pub first_break: Option<Break>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Meta {
    pub tool: String,
    pub run_id: String,
    pub target: String,
    pub transport: String,
    pub environment: String,
    pub mode: String,
    pub interrupted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CriteriaOut {
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_error_rate: f64,
    pub max_client_lag_ms: f64,
    pub violations: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub meta: Meta,
    pub criteria: CriteriaOut,
    pub levels: Vec<LevelReport>,
    pub verdict: Verdict,
    pub warnings: Vec<String>,
}

fn ms(us: u64) -> f64 {
    (us as f64 / 10.0).round() / 100.0
}

fn latency(h: &Hist) -> Latency {
    Latency {
        p50: ms(h.quantile(0.50)),
        p95: ms(h.quantile(0.95)),
        p99: ms(h.quantile(0.99)),
        max: ms(h.max()),
    }
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

pub fn evaluate_level(acc: &LevelAcc, c: &Criteria) -> LevelReport {
    let total = acc.counters.total();
    let secs = acc.elapsed_secs.max(0.001);
    let lat = latency(&acc.hist);
    let error_rate = if total == 0 {
        0.0
    } else {
        acc.counters.errors() as f64 / total as f64
    };
    let lag_p99 = ms(acc.lag.quantile(0.99));

    let mut fail = Vec::new();
    let mut invalid = Vec::new();
    if total == 0 {
        invalid.push("nenhuma chamada foi medida neste nível".to_string());
    }
    if acc.counters.violations > 0 {
        fail.push(format!(
            "{} violação(ões) de segurança (tolerância zero)",
            acc.counters.violations
        ));
    }
    if error_rate > c.max_error_rate {
        fail.push(format!(
            "taxa de erro {:.2}% > {:.2}%",
            error_rate * 100.0,
            c.max_error_rate * 100.0
        ));
    }
    if total > 0 && lat.p95 > c.p95_ms {
        fail.push(format!("p95 {:.1} ms > {:.1} ms", lat.p95, c.p95_ms));
    }
    if total > 0 && lat.p99 > c.p99_ms {
        fail.push(format!("p99 {:.1} ms > {:.1} ms", lat.p99, c.p99_ms));
    }
    if lag_p99 > c.max_client_lag_ms {
        invalid.push(format!(
            "o gerador de carga atrasou (p99 {lag_p99:.1} ms > {:.1} ms): o cliente é o gargalo; \
             use mais máquinas geradoras ou reduza os usuários por máquina",
            c.max_client_lag_ms
        ));
    }

    let status = if !fail.is_empty() && acc.counters.violations > 0 {
        Status::Fail
    } else if !invalid.is_empty() {
        Status::Invalid
    } else if !fail.is_empty() {
        Status::Fail
    } else {
        Status::Pass
    };
    let mut reasons = fail;
    reasons.extend(invalid);

    let methods = acc
        .methods
        .iter()
        .map(|(name, m)| MethodReport {
            method: name.clone(),
            requests: m.counters.total(),
            rps: round4(m.counters.total() as f64 / secs),
            latency_ms: latency(&m.hist),
            errors: m.counters.errors(),
            shed: m.counters.shed,
            violations: m.counters.violations,
            unexpected_by_status: m.unexpected_by_status.clone(),
        })
        .collect();

    let cn = &acc.counters;
    LevelReport {
        users: acc.users,
        duration_secs: round4(acc.elapsed_secs),
        requests: total,
        rps: round4(total as f64 / secs),
        latency_ms: lat,
        error_rate: round4(error_rate),
        outcomes: Outcomes {
            ok: cn.ok,
            expected_denial: cn.expected_denial,
            shed: cn.shed,
            contention: cn.contention,
            unexpected: cn.unexpected,
            transport: cn.transport,
            timeout: cn.timeout,
            violations: cn.violations,
            replay_hits: cn.replay_hits,
        },
        violations_by_kind: acc
            .violations_by_kind
            .iter()
            .map(|(k, v)| (k.to_string(), *v))
            .collect(),
        violation_samples: acc.violation_samples.clone(),
        client_lag_p99_ms: lag_p99,
        status,
        reasons,
        methods,
    }
}

fn hint_for(level: &LevelReport, prev: Option<&LevelReport>) -> (Option<String>, String) {
    let o = &level.outcomes;
    let suspect = level
        .methods
        .iter()
        .max_by(|a, b| {
            (a.errors + a.violations, a.latency_ms.p95 as u64)
                .cmp(&(b.errors + b.violations, b.latency_ms.p95 as u64))
        })
        .map(|m| m.method.clone());
    let errors = o.shed + o.contention + o.unexpected + o.transport + o.timeout;
    let hint = if o.violations > 0 {
        "uma invariante de segurança quebrou sob concorrência; trate como defeito do servidor, não como limite de capacidade".to_string()
    } else if level.status == Status::Invalid {
        "o resultado deste nível não reflete o servidor: distribua o gerador antes de concluir algo"
            .to_string()
    } else if errors > 0 && o.shed * 2 > errors {
        "a maior parte das falhas é ResourceExhausted: o rate limit da política passou a rejeitar chamadas. Isso limita a medição, não é a capacidade do servidor; ajuste personas/limites (veja `vexrs loadtest plan`)".to_string()
    } else if errors > 0 && (o.timeout + o.transport) * 2 > errors {
        "predominam timeouts e falhas de conexão: indício de saturação do servidor (pool de conexões, CPU) ou de descritores no gerador".to_string()
    } else if let Some(p) = prev.filter(|p| {
        p.rps > 0.0 && level.users as f64 >= p.users as f64 * 1.5 && level.rps < p.rps * 1.25
    }) {
        format!(
            "a vazão parou de crescer ({:.0} → {:.0} req/s ao ir de {} para {} usuários) enquanto a latência subiu: saturação. Indício de limite de CPU/pool do servidor (ou de máquina compartilhada com o gerador); confirme medindo o servidor",
            p.rps, level.rps, p.users, level.users
        )
    } else if errors > 0 {
        "o servidor devolveu status inesperados sob carga; compare com o nível anterior e olhe os logs de segurança (`x-vexrs-source-details-bin` não chega ao cliente)".to_string()
    } else {
        "latência acima do critério sem erros: indício de gargalo nos stores (Redis/Postgres) ou no handler; compare p95 por método".to_string()
    };
    (suspect, hint)
}

pub fn build_verdict(levels: &[LevelReport], mode: Mode, interrupted: bool) -> Verdict {
    let mut validated = None;
    let mut first_break = None;
    let mut any_violation = false;
    for (i, l) in levels.iter().enumerate() {
        if l.outcomes.violations > 0 {
            any_violation = true;
        }
        if first_break.is_none() {
            if l.status == Status::Pass {
                validated = Some(l.users);
            } else {
                let (suspect, hint) = hint_for(l, i.checked_sub(1).and_then(|j| levels.get(j)));
                first_break = Some(Break {
                    users: l.users,
                    reasons: l.reasons.clone(),
                    suspect_method: suspect,
                    hint,
                });
            }
        }
    }
    let all_invalid = !levels.is_empty() && levels.iter().all(|l| l.status == Status::Invalid);
    let status = if levels.is_empty() {
        Status::Invalid
    } else if any_violation {
        Status::Fail
    } else if all_invalid {
        Status::Invalid
    } else if mode == Mode::Staircase {
        if validated.is_some() {
            Status::Pass
        } else {
            Status::Fail
        }
    } else if first_break.is_none() {
        Status::Pass
    } else if levels.iter().any(|l| l.status == Status::Fail) {
        Status::Fail
    } else {
        Status::Invalid
    };

    let mut summary = match (&validated, &first_break) {
        (Some(u), None) => format!("{u} usuários simultâneos passaram em todos os critérios."),
        (Some(u), Some(b)) => format!(
            "{u} usuários simultâneos passaram; o primeiro nível a falhar foi {} usuários.",
            b.users
        ),
        (None, Some(b)) => format!(
            "nenhum nível passou; o primeiro a falhar foi {} usuários.",
            b.users
        ),
        (None, None) => "nenhum nível foi medido.".to_string(),
    };
    if any_violation {
        summary.push_str(" Houve violação de segurança sob carga.");
    }
    if interrupted {
        summary.push_str(" Execução interrompida: resultado parcial.");
    }
    Verdict {
        status,
        validated_users: validated,
        first_break,
        summary,
    }
}

pub struct ReportInput<'a> {
    pub cfg: &'a Config,
    pub run_id: u64,
    pub target: String,
    pub interrupted: bool,
    pub warnings: Vec<String>,
}

pub fn build(input: ReportInput<'_>, accs: &[LevelAcc]) -> Report {
    let cfg = input.cfg;
    let levels: Vec<LevelReport> = accs
        .iter()
        .map(|a| evaluate_level(a, &cfg.criteria))
        .collect();
    let verdict = build_verdict(&levels, cfg.load.mode, input.interrupted);
    Report {
        schema_version: 1,
        meta: Meta {
            tool: format!("vexrs-loadtest {}", env!("CARGO_PKG_VERSION")),
            run_id: format!("{:x}", input.run_id),
            target: input.target,
            transport: match cfg.target.transport {
                crate::config::Transport::Grpc => "grpc".into(),
                crate::config::Transport::GrpcWeb => "grpc-web".into(),
            },
            environment: format!("{:?}", cfg.target.environment).to_lowercase(),
            mode: format!("{:?}", cfg.load.mode).to_lowercase(),
            interrupted: input.interrupted,
        },
        criteria: CriteriaOut {
            p95_ms: cfg.criteria.p95_ms,
            p99_ms: cfg.criteria.p99_ms,
            max_error_rate: cfg.criteria.max_error_rate,
            max_client_lag_ms: cfg.criteria.max_client_lag_ms,
            violations: "tolerância zero",
        },
        levels,
        verdict,
        warnings: input.warnings,
    }
}

pub fn to_json(report: &Report) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
}

pub fn to_markdown(r: &Report) -> String {
    let mut s = String::new();
    s.push_str("# Relatório de teste de carga (Vexrs)\n\n");
    s.push_str(&format!(
        "- Alvo: `{}` ({}, ambiente `{}`)\n- Modo: `{}` · execução `{}`\n- Critérios: p95 ≤ {} ms · p99 ≤ {} ms · erros ≤ {:.2}% · atraso do gerador p99 ≤ {} ms · violações de segurança: {}\n\n",
        r.meta.target,
        r.meta.transport,
        r.meta.environment,
        r.meta.mode,
        r.meta.run_id,
        r.criteria.p95_ms,
        r.criteria.p99_ms,
        r.criteria.max_error_rate * 100.0,
        r.criteria.max_client_lag_ms,
        r.criteria.violations,
    ));
    s.push_str(&format!(
        "## Veredito: {}\n\n{}\n\n",
        r.verdict.status.label(),
        r.verdict.summary
    ));
    if let Some(b) = &r.verdict.first_break {
        s.push_str(&format!(
            "**Primeiro nível a falhar: {} usuários**\n\n",
            b.users
        ));
        for reason in &b.reasons {
            s.push_str(&format!("- {reason}\n"));
        }
        if let Some(m) = &b.suspect_method {
            s.push_str(&format!("- método mais suspeito: `{m}`\n"));
        }
        s.push_str(&format!("\nLeitura: {}\n\n", b.hint));
    }
    s.push_str("## Níveis\n\n");
    s.push_str("| Usuários | Req | req/s | p50 ms | p95 ms | p99 ms | Erros | Shed | Violações | Atraso p99 ms | Status |\n");
    s.push_str("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:--|\n");
    for l in &r.levels {
        let errs = l.outcomes.shed
            + l.outcomes.contention
            + l.outcomes.unexpected
            + l.outcomes.transport
            + l.outcomes.timeout;
        s.push_str(&format!(
            "| {} | {} | {:.1} | {:.1} | {:.1} | {:.1} | {} ({:.2}%) | {} | {} | {:.1} | {} |\n",
            l.users,
            l.requests,
            l.rps,
            l.latency_ms.p50,
            l.latency_ms.p95,
            l.latency_ms.p99,
            errs,
            l.error_rate * 100.0,
            l.outcomes.shed,
            l.outcomes.violations,
            l.client_lag_p99_ms,
            l.status.label(),
        ));
    }
    s.push('\n');
    for l in r.levels.iter().filter(|l| !l.violation_samples.is_empty()) {
        s.push_str(&format!(
            "### Violações no nível de {} usuários\n\n",
            l.users
        ));
        for (k, n) in &l.violations_by_kind {
            s.push_str(&format!("- `{k}`: {n}\n"));
        }
        for sample in &l.violation_samples {
            s.push_str(&format!("  - exemplo: {sample}\n"));
        }
        s.push('\n');
    }
    if let Some(last) = r.levels.last() {
        s.push_str(&format!(
            "## Por método (nível de {} usuários)\n\n",
            last.users
        ));
        s.push_str(
            "| Método | Req | req/s | p50 ms | p95 ms | p99 ms | Erros | Shed | Violações |\n",
        );
        s.push_str("|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
        for m in &last.methods {
            s.push_str(&format!(
                "| `{}` | {} | {:.1} | {:.1} | {:.1} | {:.1} | {} | {} | {} |\n",
                m.method,
                m.requests,
                m.rps,
                m.latency_ms.p50,
                m.latency_ms.p95,
                m.latency_ms.p99,
                m.errors,
                m.shed,
                m.violations
            ));
        }
        s.push('\n');
    }
    if let Some(last) = r.levels.last() {
        let unexpected: Vec<_> = last
            .methods
            .iter()
            .filter(|m| !m.unexpected_by_status.is_empty())
            .collect();
        if !unexpected.is_empty() {
            s.push_str("### Status inesperados (o passo esperava outra coisa)\n\n");
            for m in unexpected {
                let list = m
                    .unexpected_by_status
                    .iter()
                    .map(|(k, n)| format!("{k} ×{n}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                s.push_str(&format!("- `{}`: {list}\n", m.method));
            }
            s.push_str(
                "\nSe o status é o comportamento correto do servidor, declare-o no passo com `expect`.\n\n",
            );
        }
    }
    if !r.warnings.is_empty() {
        s.push_str("## Avisos da análise prévia\n\n");
        for w in &r.warnings {
            s.push_str(&format!("- {w}\n"));
        }
        s.push('\n');
    }
    s.push_str(
        "> `Shed` = respostas `ResourceExhausted` do gate de taxa; não medem capacidade. \
         Violações são invariantes de segurança quebradas sob carga (acesso negado concedido, \
         vazamento de existência, replay de idempotência ausente).\n",
    );
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code::{Outcome, ViolationKind};

    fn acc_with(users: u32, f: impl FnOnce(&mut LevelAcc)) -> LevelAcc {
        let mut a = LevelAcc::new(users);
        a.elapsed_secs = 10.0;
        f(&mut a);
        a
    }

    fn crit() -> Criteria {
        Criteria {
            p95_ms: 100.0,
            p99_ms: 200.0,
            max_error_rate: 0.01,
            max_client_lag_ms: 50.0,
        }
    }

    fn healthy(a: &mut LevelAcc, n: u64) {
        for _ in 0..n {
            a.record("p.S/M", Some(20_000), &Outcome::Ok);
            a.record_lag(1_000);
        }
    }

    #[test]
    fn healthy_level_passes() {
        let a = acc_with(10, |a| healthy(a, 500));
        let l = evaluate_level(&a, &crit());
        assert_eq!(l.status, Status::Pass, "{:?}", l.reasons);
        assert!((l.rps - 50.0).abs() < 0.01);
    }

    #[test]
    fn slow_level_fails_on_latency() {
        let a = acc_with(10, |a| {
            for _ in 0..100 {
                a.record("p.S/M", Some(300_000), &Outcome::Ok);
                a.record_lag(1_000);
            }
        });
        let l = evaluate_level(&a, &crit());
        assert_eq!(l.status, Status::Fail);
        assert!(l.reasons.iter().any(|r| r.contains("p95")));
    }

    #[test]
    fn any_violation_fails_even_when_everything_else_is_perfect() {
        let a = acc_with(10, |a| {
            healthy(a, 10_000);
            a.record(
                "p.S/M",
                Some(1_000),
                &Outcome::Violation(ViolationKind::DeniedAccessSucceeded),
            );
        });
        let l = evaluate_level(&a, &crit());
        assert_eq!(l.status, Status::Fail);
        assert!(l.reasons[0].contains("violação"));
    }

    #[test]
    fn client_lag_marks_level_invalid_not_failed() {
        let a = acc_with(10, |a| {
            for _ in 0..100 {
                a.record("p.S/M", Some(20_000), &Outcome::Ok);
                a.record_lag(500_000);
            }
        });
        let l = evaluate_level(&a, &crit());
        assert_eq!(l.status, Status::Invalid);
        assert!(l.reasons.iter().any(|r| r.contains("gargalo")));
    }

    #[test]
    fn shed_counts_as_error_and_hint_blames_the_rate_limit() {
        let a = acc_with(10, |a| {
            healthy(a, 50);
            for _ in 0..50 {
                a.record("p.S/M", Some(1_000), &Outcome::Shed);
            }
        });
        let l = evaluate_level(&a, &crit());
        assert_eq!(l.status, Status::Fail);
        let v = build_verdict(&[l], Mode::Hold, false);
        let b = v.first_break.expect("break");
        assert!(b.hint.contains("rate limit"), "{}", b.hint);
    }

    #[test]
    fn staircase_verdict_finds_last_good_level_and_first_break() {
        let good = |u| evaluate_level(&acc_with(u, |a| healthy(a, 500)), &crit());
        let bad = evaluate_level(
            &acc_with(300, |a| {
                for _ in 0..100 {
                    a.record("p.S/M", Some(900_000), &Outcome::Ok);
                    a.record_lag(1_000);
                }
            }),
            &crit(),
        );
        let v = build_verdict(
            &[good(50), good(100), bad, good(400)],
            Mode::Staircase,
            false,
        );
        assert_eq!(v.status, Status::Pass);
        assert_eq!(v.validated_users, Some(100));
        assert_eq!(v.first_break.as_ref().map(|b| b.users), Some(300));
    }

    #[test]
    fn plateaued_throughput_with_rising_latency_is_reported_as_saturation() {
        let level = |users: u32, n: u64, lat_us: u64| {
            evaluate_level(
                &acc_with(users, |a| {
                    for _ in 0..n {
                        a.record("p.S/M", Some(lat_us), &Outcome::Ok);
                        a.record_lag(100);
                    }
                }),
                &crit(),
            )
        };
        // 100 usuários: 10 000 req em 10 s (1000 req/s); 400 usuários: ~mesma vazão, latência alta.
        let v = build_verdict(
            &[level(100, 10_000, 20_000), level(400, 10_500, 900_000)],
            Mode::Staircase,
            false,
        );
        let b = v.first_break.expect("break");
        assert!(b.hint.contains("vazão parou de crescer"), "{}", b.hint);
        assert_eq!(v.validated_users, Some(100));
    }

    #[test]
    fn hold_that_fails_is_fail_and_no_levels_is_invalid() {
        let bad = evaluate_level(
            &acc_with(10, |a| {
                for _ in 0..10 {
                    a.record(
                        "p.S/M",
                        Some(1_000),
                        &Outcome::Unexpected("Internal".into()),
                    );
                    a.record_lag(100);
                }
            }),
            &crit(),
        );
        assert_eq!(
            build_verdict(&[bad], Mode::Hold, false).status,
            Status::Fail
        );
        assert_eq!(
            build_verdict(&[], Mode::Hold, false).status,
            Status::Invalid
        );
    }

    #[test]
    fn markdown_lists_unexpected_statuses_per_method() {
        let cfg = crate::config::Config::parse(
            r#"
[target]
url = "http://127.0.0.1:1"
[load]
users = 1
[[persona]]
name = "a"
kind = "anonymous"
[[journey]]
name = "j"
[[journey.step]]
method = "p.S/M"
"#,
        )
        .expect("cfg");
        let a = acc_with(1, |a| {
            for _ in 0..20 {
                a.record(
                    "p.S/M",
                    Some(1_000),
                    &Outcome::Unexpected("NotFound".into()),
                );
                a.record_lag(100);
            }
        });
        let report = build(
            ReportInput {
                cfg: &cfg,
                run_id: 1,
                target: "x".into(),
                interrupted: false,
                warnings: vec![],
            },
            &[a],
        );
        let md = to_markdown(&report);
        assert!(md.contains("Status inesperados"));
        assert!(md.contains("NotFound ×20"));
    }

    #[test]
    fn markdown_and_json_render() {
        let cfg = crate::config::Config::parse(
            r#"
[target]
url = "http://127.0.0.1:1"
[load]
users = 10
[[persona]]
name = "a"
kind = "anonymous"
[[journey]]
name = "j"
[[journey.step]]
method = "p.S/M"
"#,
        )
        .expect("cfg");
        let a = acc_with(10, |a| healthy(a, 100));
        let report = build(
            ReportInput {
                cfg: &cfg,
                run_id: 0xabc,
                target: "127.0.0.1:1".into(),
                interrupted: false,
                warnings: vec!["aviso de teste".into()],
            },
            &[a],
        );
        let md = to_markdown(&report);
        assert!(md.contains("Veredito: APROVADO"));
        assert!(md.contains("aviso de teste"));
        assert!(md.contains("`p.S/M`"));
        assert!(!md.contains("Status inesperados"));
        let json = to_json(&report);
        assert!(json.contains("\"validated_users\": 10"));
    }
}
