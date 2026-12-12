//! Policy report and per-method authorization matrix. Shows declared policies; does not prove runtime behavior.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::model::PolicyModel;
use crate::types::{ApiKeyAccess, Auth, MinRole};
use crate::validate::{
    effective_engine_stage, effective_scope, validate, ValidateOptions, Violation,
};

const HEADER: [&str; 8] = [
    "MÉTODO", "AUTH", "PAPEL", "ESCOPO", "API KEY", "RATE", "IDEMP.", "ENGINE",
];

/// Limite padrão acima do qual um método `ANONYMOUS` recebe aviso no relatório (req/min).
const HIGH_ANONYMOUS_RPM: u64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReportFormat {
    #[default]
    Text,
    Markdown,
    Json,
}

impl ReportFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.to_ascii_lowercase().as_str() {
            "text" | "txt" => Ok(Self::Text),
            "markdown" | "md" => Ok(Self::Markdown),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "formato inválido `{}` (use text, markdown ou json)",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportWarning {
    pub code: &'static str,
    pub target: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetException {
    pub method: String,
    pub field: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodReportRow {
    pub method: String,
    pub has_policy: bool,
    pub auth: String,
    pub role: String,
    pub scope: String,
    pub api_key: String,
    pub rate: String,
    pub idempotent: Option<bool>,
    pub engine: String,
    pub policy_count: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StalePolicyReview {
    pub policy_id: String,
    pub reviewed_date: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyReport {
    pub total_methods: usize,
    pub valid_methods: usize,
    pub error_methods: usize,
    pub rows: Vec<MethodReportRow>,
    pub violations: Vec<Violation>,
    pub warnings: Vec<ReportWarning>,
    pub target_exceptions: Vec<TargetException>,
    pub unreviewed_policies: Vec<StalePolicyReview>,
}

fn dash() -> String {
    "—".to_string()
}

pub fn build_rows(model: &PolicyModel) -> Vec<MethodReportRow> {
    let mut rows = Vec::new();
    for service in &model.services {
        for method in &service.methods {
            let name = service.method_full_name(method);
            match &method.policy {
                None => rows.push(MethodReportRow {
                    method: name,
                    has_policy: false,
                    auth: "SEM POLÍTICA".to_string(),
                    role: dash(),
                    scope: dash(),
                    api_key: dash(),
                    rate: dash(),
                    idempotent: None,
                    engine: dash(),
                    policy_count: None,
                }),
                Some(p) => {
                    let scope = effective_scope(p, service.policy.as_ref());
                    let engine_stage = effective_engine_stage(p, service.policy.as_ref());
                    let role = if p.min_role == MinRole::Unspecified {
                        dash()
                    } else {
                        p.min_role.as_str().to_string()
                    };
                    let rate = match &p.rate {
                        Some(r) => format!("{}/{}s", r.requests, r.per_seconds),
                        None => dash(),
                    };
                    rows.push(MethodReportRow {
                        method: name,
                        has_policy: true,
                        auth: p.auth.as_str().to_string(),
                        role,
                        scope: scope.as_str().to_string(),
                        api_key: p.api_key.as_str().to_string(),
                        rate,
                        idempotent: Some(p.idempotent),
                        engine: engine_stage.as_str().to_string(),
                        policy_count: None,
                    });
                }
            }
        }
    }
    rows
}

/// Collects suspicious-pattern warnings (non-fatal, surfaced for code review).
pub fn collect_warnings(model: &PolicyModel) -> Vec<ReportWarning> {
    let mut out = Vec::new();
    for service in &model.services {
        for method in &service.methods {
            let Some(policy) = &method.policy else {
                continue;
            };
            let full = service.method_full_name(method);

            if policy.auth == Auth::Required
                && policy.api_key == ApiKeyAccess::Allowed
                && !policy.read_only
                && !policy.idempotent
            {
                out.push(ReportWarning {
                    code: "API_KEY_NON_IDEMPOTENT_MUTATION",
                    target: full.clone(),
                    message: "`api_key: ALLOWED` em mutação sem `idempotent`".to_string(),
                });
            }

            if policy.auth == Auth::Anonymous {
                if let Some(rate) = &policy.rate {
                    if rate.per_seconds > 0
                        && (rate.requests as u64) * 60
                            > HIGH_ANONYMOUS_RPM * (rate.per_seconds as u64)
                    {
                        out.push(ReportWarning {
                            code: "ANONYMOUS_HIGH_RATE_LIMIT",
                            target: full,
                            message: format!(
                                "limite de taxa alto para método anônimo ({}/{}s)",
                                rate.requests, rate.per_seconds
                            ),
                        });
                    }
                }
            }
        }
    }
    out
}

/// Lists declared `target` field exceptions on authenticated request messages.
pub fn collect_target_exceptions(model: &PolicyModel) -> Vec<TargetException> {
    let mut out = Vec::new();
    for service in &model.services {
        for method in &service.methods {
            let method_full = service.method_full_name(method);
            for field in &method.request_fields {
                if let Some(fp) = field.policy.as_ref().filter(|p| p.target) {
                    out.push(TargetException {
                        method: method_full.clone(),
                        field: field.name.clone(),
                        reason: fp.reason.clone(),
                    });
                }
            }
        }
    }
    out
}

fn count_error_methods(model: &PolicyModel, violations: &[Violation]) -> usize {
    let mut failing: BTreeSet<String> = BTreeSet::new();
    for service in &model.services {
        let svc_full = service.full_name();
        let service_has_error = violations.iter().any(|v| v.target == svc_full);
        for method in &service.methods {
            let full = service.method_full_name(method);
            let method_has_error = violations
                .iter()
                .any(|v| v.target == full || v.target.starts_with(&format!("{} (", full)));
            if service_has_error || method_has_error {
                failing.insert(full);
            }
        }
    }
    failing.len()
}

pub fn analyze(model: &PolicyModel, opts: &ValidateOptions) -> PolicyReport {
    analyze_with_engine(model, opts, &BTreeMap::new(), Vec::new())
}

/// Analisa o modelo incluindo contagens de políticas do motor por método (`permit`/`forbid`) e revisões pendentes.
pub fn analyze_with_engine(
    model: &PolicyModel,
    opts: &ValidateOptions,
    policy_counts: &BTreeMap<String, (usize, usize)>,
    unreviewed_policies: Vec<StalePolicyReview>,
) -> PolicyReport {
    let violations = validate(model, opts);
    let warnings = collect_warnings(model);
    let target_exceptions = collect_target_exceptions(model);
    let mut rows = build_rows(model);
    if !policy_counts.is_empty() {
        for row in &mut rows {
            if let Some(&(permits, forbids)) = policy_counts.get(&row.method) {
                row.policy_count = Some(format!("{}P/{}F", permits, forbids));
            } else {
                row.policy_count = Some(dash());
            }
        }
    }
    let total_methods = rows.len();
    let error_methods = count_error_methods(model, &violations);
    let valid_methods = total_methods.saturating_sub(error_methods);

    PolicyReport {
        total_methods,
        valid_methods,
        error_methods,
        rows,
        violations,
        warnings,
        target_exceptions,
        unreviewed_policies,
    }
}

fn render_text_matrix(rows: &[MethodReportRow]) -> String {
    let show_policies = rows.iter().any(|r| r.policy_count.is_some());
    let mut headers: Vec<&str> = HEADER.to_vec();
    if show_policies {
        headers.push("POLÍTICAS");
    }

    let table_rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            let idemp = match r.idempotent {
                Some(true) => "sim".to_string(),
                Some(false) => "não".to_string(),
                None => dash(),
            };
            let mut cells = vec![
                r.method.clone(),
                r.auth.clone(),
                r.role.clone(),
                r.scope.clone(),
                r.api_key.clone(),
                r.rate.clone(),
                idemp,
                r.engine.clone(),
            ];
            if show_policies {
                cells.push(r.policy_count.clone().unwrap_or_else(dash));
            }
            cells
        })
        .collect();

    let mut widths = vec![0usize; headers.len()];
    for (i, h) in headers.iter().enumerate() {
        widths[i] = h.chars().count();
    }
    for row in &table_rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }

    let render = |cells: Vec<&str>| -> String {
        let mut line = String::new();
        for (i, cell) in cells.iter().enumerate() {
            line.push_str(&format!("{:<w$}", cell, w = widths[i]));
            if i + 1 < cells.len() {
                line.push_str("  ");
            }
        }
        line.trim_end().to_string()
    };

    let mut out = String::new();
    out.push_str(&render(headers));
    out.push('\n');
    for row in &table_rows {
        out.push_str(&render(row.iter().map(|s| s.as_str()).collect()));
        out.push('\n');
    }
    out
}

/// Matriz de política por método, em texto.
pub fn matrix(model: &PolicyModel) -> String {
    render_text_matrix(&build_rows(model))
}

fn format_summary_line(r: &PolicyReport) -> String {
    let err_word = "com erro";
    let warn_word = if r.warnings.len() == 1 {
        "aviso"
    } else {
        "avisos"
    };
    let exc_word = if r.target_exceptions.len() == 1 {
        "exceção"
    } else {
        "exceções"
    };
    format!(
        "vexrs report: {} métodos · {} válidos · {} {} · {} {} · {} {} `target`",
        r.total_methods,
        r.valid_methods,
        r.error_methods,
        err_word,
        r.warnings.len(),
        warn_word,
        r.target_exceptions.len(),
        exc_word
    )
}

fn format_text(r: &PolicyReport) -> String {
    let mut out = format!("{}\n\n", format_summary_line(r));
    out.push_str(&render_text_matrix(&r.rows));

    if !r.violations.is_empty()
        || !r.warnings.is_empty()
        || !r.target_exceptions.is_empty()
        || !r.unreviewed_policies.is_empty()
    {
        out.push('\n');
    }

    for v in &r.violations {
        let _ = writeln!(
            out,
            "ERRO   {}  [{}] {}",
            v.target,
            v.invariant.code(),
            v.message
        );
    }
    for w in &r.warnings {
        let _ = writeln!(out, "AVISO  {}  [{}] {}", w.target, w.code, w.message);
    }
    for t in &r.target_exceptions {
        let _ = writeln!(out, "ALVO   {}.{}  motivo: {}", t.method, t.field, t.reason);
    }
    for p in &r.unreviewed_policies {
        let _ = writeln!(out, "REVISÃO {}  {}", p.policy_id, p.detail);
    }
    out.push_str("\nstores: em memória (só instância única)\n");
    out
}

fn format_markdown(r: &PolicyReport) -> String {
    let show_policies = r.rows.iter().any(|row| row.policy_count.is_some());
    let mut out = String::new();
    let _ = writeln!(out, "## {}", format_summary_line(r));
    out.push('\n');
    if show_policies {
        out.push_str(
            "| Método | Auth | Papel | Escopo | API key | Rate | Idemp. | Engine | Políticas |\n",
        );
        out.push_str("|---|---|---|---|---|---|---|---|---|\n");
    } else {
        out.push_str("| Método | Auth | Papel | Escopo | API key | Rate | Idemp. | Engine |\n");
        out.push_str("|---|---|---|---|---|---|---|---|\n");
    }
    for row in &r.rows {
        let idemp = match row.idempotent {
            Some(true) => "sim",
            Some(false) => "não",
            None => "—",
        };
        if show_policies {
            let pol = row.policy_count.as_deref().unwrap_or("—");
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} | {} | {} | {} | {} | {} |",
                row.method,
                row.auth,
                row.role,
                row.scope,
                row.api_key,
                row.rate,
                idemp,
                row.engine,
                pol
            );
        } else {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} | {} | {} | {} | {} |",
                row.method, row.auth, row.role, row.scope, row.api_key, row.rate, idemp, row.engine
            );
        }
    }

    if !r.violations.is_empty() {
        out.push_str("\n### Erros\n\n");
        for v in &r.violations {
            let _ = writeln!(
                out,
                "- **[{}]** `{}` — {}",
                v.invariant.code(),
                v.target,
                v.message
            );
        }
    }
    if !r.warnings.is_empty() {
        out.push_str("\n### Avisos\n\n");
        for w in &r.warnings {
            let _ = writeln!(out, "- **[{}]** `{}` — {}", w.code, w.target, w.message);
        }
    }
    if !r.target_exceptions.is_empty() {
        out.push_str("\n### Exceções `target`\n\n");
        for t in &r.target_exceptions {
            let _ = writeln!(out, "- `{}.{}` — {}", t.method, t.field, t.reason);
        }
    }
    if !r.unreviewed_policies.is_empty() {
        out.push_str("\n### Políticas sem revisão recente\n\n");
        for p in &r.unreviewed_policies {
            let _ = writeln!(out, "- `{}` — {}", p.policy_id, p.detail);
        }
    }
    out.push_str("\nstores: em memória (só instância única)\n");
    out
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_json(r: &PolicyReport) -> String {
    let mut out = String::from("{\n");
    let _ = writeln!(out, "  \"summary\": {{");
    let _ = writeln!(out, "    \"total_methods\": {},", r.total_methods);
    let _ = writeln!(out, "    \"valid_methods\": {},", r.valid_methods);
    let _ = writeln!(out, "    \"error_methods\": {},", r.error_methods);
    let _ = writeln!(out, "    \"violations\": {},", r.violations.len());
    let _ = writeln!(out, "    \"warnings\": {},", r.warnings.len());
    let _ = writeln!(
        out,
        "    \"target_exceptions\": {},",
        r.target_exceptions.len()
    );
    let _ = writeln!(out, "    \"stores\": \"em memória (só instância única)\"");
    let _ = writeln!(out, "  }},");

    out.push_str("  \"methods\": [");
    for (idx, row) in r.rows.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let idemp = match row.idempotent {
            Some(b) => b.to_string(),
            None => "null".to_string(),
        };
        let _ = write!(
            out,
            "\n    {{\"method\":{},\"has_policy\":{},\"auth\":{},\"role\":{},\"scope\":{},\"api_key\":{},\"rate\":{},\"idempotent\":{},\"engine\":{},\"policies\":{}}}",
            json_escape(&row.method),
            row.has_policy,
            json_escape(&row.auth),
            json_escape(&row.role),
            json_escape(&row.scope),
            json_escape(&row.api_key),
            json_escape(&row.rate),
            idemp,
            json_escape(&row.engine),
            row.policy_count
                .as_deref()
                .map(json_escape)
                .unwrap_or_else(|| "null".to_string())
        );
    }
    if !r.rows.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("],\n");

    out.push_str("  \"violations\": [");
    for (idx, v) in r.violations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "\n    {{\"invariant\":{},\"target\":{},\"message\":{}}}",
            json_escape(v.invariant.code()),
            json_escape(&v.target),
            json_escape(&v.message)
        );
    }
    if !r.violations.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("],\n");

    out.push_str("  \"warnings\": [");
    for (idx, w) in r.warnings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "\n    {{\"code\":{},\"target\":{},\"message\":{}}}",
            json_escape(w.code),
            json_escape(&w.target),
            json_escape(&w.message)
        );
    }
    if !r.warnings.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("],\n");

    out.push_str("  \"target_exceptions\": [");
    for (idx, t) in r.target_exceptions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "\n    {{\"method\":{},\"field\":{},\"reason\":{}}}",
            json_escape(&t.method),
            json_escape(&t.field),
            json_escape(&t.reason)
        );
    }
    if !r.target_exceptions.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("]\n}\n");
    out
}

pub fn format_report(report: &PolicyReport, format: ReportFormat) -> String {
    match format {
        ReportFormat::Text => format_text(report),
        ReportFormat::Markdown => format_markdown(report),
        ReportFormat::Json => format_json(report),
    }
}

/// Resumo + matriz + violações + avisos + exceções `target` em texto.
pub fn report(model: &PolicyModel, opts: &ValidateOptions) -> String {
    let analyzed = analyze(model, opts);
    format_report(&analyzed, ReportFormat::Text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo;
    use crate::model::{FieldInfo, MethodInfo, ServiceInfo};
    use crate::types::{
        FieldPolicy, MethodPolicy, RateKey, RateLimit, Scope, ServicePolicy, Surface,
    };

    #[test]
    fn matrix_lists_every_method() {
        let text = matrix(&demo::valid_model());
        assert!(text.contains("ENGINE"));
        assert!(text.contains("WidgetService/ListWidgets"));
        assert!(text.contains("WidgetService/DeleteWidget"));
        assert!(text.contains("ADMIN_ROLE"));
        assert!(text.contains("StatusService/GetStatus"));
    }

    #[test]
    fn broken_model_report_shows_errors_and_counts() {
        let text = report(&demo::broken_model(), &ValidateOptions::default());
        assert!(text.contains("SEM POLÍTICA"));
        assert!(text.contains("ERRO"));
        assert!(text.contains("[I1]"));
        assert!(text.contains("6 métodos · 4 válidos · 2 com erro"));
    }

    #[test]
    fn warnings_detect_api_key_non_idempotent_mutation_and_high_anonymous_rate() {
        let model = PolicyModel {
            services: vec![ServiceInfo {
                package: "fixture.v1".to_string(),
                name: "WidgetService".to_string(),
                policy: Some(ServicePolicy {
                    surface: Surface::Api,
                    default_scope: Scope::Tenant,
                    ..ServicePolicy::default()
                }),
                methods: vec![
                    MethodInfo {
                        name: "ImportWidgets".to_string(),
                        policy: Some(MethodPolicy {
                            auth: Auth::Required,
                            min_role: MinRole::Member,
                            api_key: ApiKeyAccess::Allowed,
                            read_only: false,
                            idempotent: false,
                            ..MethodPolicy::default()
                        }),
                        ..MethodInfo::default()
                    },
                    MethodInfo {
                        name: "ListWidgets".to_string(),
                        policy: Some(MethodPolicy {
                            auth: Auth::Required,
                            min_role: MinRole::Member,
                            api_key: ApiKeyAccess::Allowed,
                            read_only: true,
                            idempotent: false,
                            ..MethodPolicy::default()
                        }),
                        ..MethodInfo::default()
                    },
                    MethodInfo {
                        name: "PublicSearch".to_string(),
                        policy: Some(MethodPolicy {
                            auth: Auth::Anonymous,
                            scope: Scope::None,
                            rate: Some(RateLimit {
                                requests: 600,
                                per_seconds: 60,
                                key: RateKey::ByIp,
                            }),
                            ..MethodPolicy::default()
                        }),
                        ..MethodInfo::default()
                    },
                ],
            }],
            ..PolicyModel::default()
        };

        let analyzed = analyze(&model, &ValidateOptions::default());
        assert!(analyzed.violations.is_empty());
        assert_eq!(analyzed.warnings.len(), 2);
        assert_eq!(analyzed.warnings[0].code, "API_KEY_NON_IDEMPOTENT_MUTATION");
        assert!(analyzed.warnings[0].target.ends_with("/ImportWidgets"));
        assert_eq!(analyzed.warnings[1].code, "ANONYMOUS_HIGH_RATE_LIMIT");
        assert!(analyzed.warnings[1].target.ends_with("/PublicSearch"));

        let text = format_report(&analyzed, ReportFormat::Text);
        assert!(text.contains("3 válidos · 0 com erro · 2 avisos"));
        assert!(text.contains("AVISO"));
        assert!(text.contains("stores: em memória (só instância única)"));
    }

    #[test]
    fn formats_target_exceptions_in_markdown_and_json() {
        let model = PolicyModel {
            services: vec![ServiceInfo {
                package: "fixture.v1".to_string(),
                name: "WidgetService".to_string(),
                policy: Some(ServicePolicy {
                    surface: Surface::Api,
                    default_scope: Scope::Tenant,
                    ..ServicePolicy::default()
                }),
                methods: vec![MethodInfo {
                    name: "TransferWidget".to_string(),
                    policy: Some(MethodPolicy {
                        auth: Auth::Required,
                        min_role: MinRole::AdminRole,
                        api_key: ApiKeyAccess::Denied,
                        idempotent: true,
                        ..MethodPolicy::default()
                    }),
                    request_fields: vec![FieldInfo {
                        name: "user_id".to_string(),
                        policy: Some(FieldPolicy {
                            target: true,
                            reason: "transferência para destinatário \"admin\"".to_string(),
                        }),
                        ..FieldInfo::default()
                    }],
                    ..MethodInfo::default()
                }],
            }],
            ..PolicyModel::default()
        };

        let analyzed = analyze(&model, &ValidateOptions::default());
        assert!(analyzed.violations.is_empty());
        assert_eq!(analyzed.target_exceptions.len(), 1);

        let md = format_report(&analyzed, ReportFormat::Markdown);
        assert!(md.contains("| Método | Auth |"));
        assert!(md.contains("### Exceções `target`"));
        assert!(md.contains("WidgetService/TransferWidget.user_id"));

        let json = format_report(&analyzed, ReportFormat::Json);
        assert!(json.contains("\"total_methods\": 1"));
        assert!(json.contains("\"target_exceptions\": 1"));
        assert!(json.contains("\\\"admin\\\""));
    }
}
