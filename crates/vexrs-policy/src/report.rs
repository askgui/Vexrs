//! Relatório e matriz de política (spec §14.2). Mostra declarações, não prova comportamento.

use crate::model::PolicyModel;
use crate::types::MinRole;
use crate::validate::{effective_scope, validate, ValidateOptions};

const HEADER: [&str; 7] = [
    "MÉTODO", "AUTH", "PAPEL", "ESCOPO", "API KEY", "RATE", "IDEMP.",
];

fn dash() -> String {
    "—".to_string()
}

/// Matriz de política por método, em texto.
pub fn matrix(model: &PolicyModel) -> String {
    let mut rows: Vec<[String; 7]> = Vec::new();

    for service in &model.services {
        for method in &service.methods {
            let name = service.method_full_name(method);
            match &method.policy {
                None => rows.push([
                    name,
                    "SEM POLÍTICA".to_string(),
                    dash(),
                    dash(),
                    dash(),
                    dash(),
                    dash(),
                ]),
                Some(p) => {
                    let scope = effective_scope(p, service.policy.as_ref());
                    let role = if p.min_role == MinRole::Unspecified {
                        dash()
                    } else {
                        p.min_role.as_str().to_string()
                    };
                    let rate = match &p.rate {
                        Some(r) => format!("{}/{}s", r.requests, r.per_seconds),
                        None => dash(),
                    };
                    rows.push([
                        name,
                        p.auth.as_str().to_string(),
                        role,
                        scope.as_str().to_string(),
                        p.api_key.as_str().to_string(),
                        rate,
                        (if p.idempotent { "sim" } else { "não" }).to_string(),
                    ]);
                }
            }
        }
    }

    let mut widths = [0usize; 7];
    for (i, h) in HEADER.iter().enumerate() {
        widths[i] = h.chars().count();
    }
    for row in &rows {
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
    out.push_str(&render(HEADER.to_vec()));
    out.push('\n');
    for row in &rows {
        out.push_str(&render(row.iter().map(|s| s.as_str()).collect()));
        out.push('\n');
    }
    out
}

/// Resumo + matriz + violações. (Avisos de lint ainda não implementados: veja docs/FIRST-TASKS.md.)
pub fn report(model: &PolicyModel, opts: &ValidateOptions) -> String {
    let violations = validate(model, opts);
    let mut out = format!(
        "vexrs report: {} métodos · {} violações\n\n",
        model.method_count(),
        violations.len()
    );
    out.push_str(&matrix(model));
    for v in &violations {
        out.push_str(&format!(
            "\nERRO   {}  [{}] {}",
            v.target,
            v.invariant.code(),
            v.message
        ));
    }
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo;

    #[test]
    fn matrix_lists_every_method() {
        let text = matrix(&demo::valid_model());
        assert!(text.contains("NotesService/ListNotes"));
        assert!(text.contains("NotesService/DeleteNote"));
        assert!(text.contains("ADMIN_ROLE"));
        assert!(text.contains("StatusService/GetStatus"));
    }

    #[test]
    fn broken_model_report_shows_errors() {
        let text = report(&demo::broken_model(), &ValidateOptions::default());
        assert!(text.contains("SEM POLÍTICA"));
        assert!(text.contains("ERRO"));
        assert!(text.contains("[I1]"));
    }
}
