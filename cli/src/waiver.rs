//! Parser e avaliação de waivers versionados (`.vexrs/waivers.toml`) para `vexrs diff`.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use vexrs_core::CivilDate;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiver {
    pub method: Option<String>,
    pub policy_id: Option<String>,
    pub field: Option<String>,
    pub reason: String,
    pub owner: String,
    pub expires: Option<String>,
}

impl Waiver {
    pub fn matches_method_field(&self, method: &str, field: Option<&str>) -> bool {
        let Some(ref wm) = self.method else {
            return false;
        };
        if wm != "*" && wm != method {
            return false;
        }
        match (&self.field, field) {
            (None, _) => true,
            (Some(wf), Some(f)) => wf == f,
            (Some(_), None) => false,
        }
    }

    pub fn matches_policy(&self, policy_id: &str) -> bool {
        self.policy_id
            .as_deref()
            .is_some_and(|wp| wp == "*" || wp == policy_id)
    }
}

#[derive(Default)]
struct WaiverBuilder {
    method: Option<String>,
    policy_id: Option<String>,
    field: Option<String>,
    reason: Option<String>,
    owner: Option<String>,
    expires: Option<String>,
}

impl WaiverBuilder {
    fn build(self, idx: usize, today_days: i64) -> Result<Waiver, String> {
        if self.method.as_deref().is_none_or(|s| s.trim().is_empty())
            && self
                .policy_id
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
        {
            return Err(format!(
                "waiver #{}: informe `method` ou `policy_id` não vazio",
                idx
            ));
        }
        let reason = self
            .reason
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("waiver #{}: campo `reason` obrigatório", idx))?;
        let owner = self
            .owner
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("waiver #{}: campo `owner` obrigatório", idx))?;

        if let Some(ref exp) = self.expires {
            let exp_days = parse_and_validate_date(exp)
                .ok_or_else(|| format!("waiver #{}: data `expires` inválida `{}`", idx, exp))?;
            if exp_days < today_days {
                return Err(format!(
                    "waiver #{} expirado em {} (owner: {})",
                    idx, exp, owner
                ));
            }
        }

        Ok(Waiver {
            method: self.method,
            policy_id: self.policy_id,
            field: self.field,
            reason,
            owner,
            expires: self.expires,
        })
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_and_validate_date(raw: &str) -> Option<i64> {
    let mut parts = raw.trim().split('-');
    let y: i32 = parts.next()?.parse().ok()?;
    let m: i32 = parts.next()?.parse().ok()?;
    let d: i32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    CivilDate::new(y, m, d).ok()?;
    Some(days_from_civil(i64::from(y), i64::from(m), i64::from(d)))
}

fn today_epoch_days() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    secs / 86_400
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_quoted_toml_str(raw: &str, line_no: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('"') || !trimmed.ends_with('"') || trimmed.len() < 2 {
        return Err(format!(
            "linha {}: valor deve estar entre aspas duplas",
            line_no
        ));
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    return Err(format!(
                        "linha {}: escape desconhecido `\\{}`",
                        line_no, other
                    ))
                }
                None => return Err(format!("linha {}: escape incompleto", line_no)),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

pub fn load_waivers(path: &Path) -> Result<Vec<Waiver>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "falha ao ler arquivo de waivers `{}`: {}",
            path.display(),
            e
        )
    })?;
    let today_days = today_epoch_days();
    let mut out = Vec::new();
    let mut current: Option<WaiverBuilder> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let clean = strip_toml_comment(raw_line).trim();
        if clean.is_empty() {
            continue;
        }
        if clean == "[[waiver]]" {
            if let Some(prev) = current.take() {
                out.push(prev.build(out.len() + 1, today_days)?);
            }
            current = Some(WaiverBuilder::default());
            continue;
        }
        let Some(ref mut builder) = current else {
            return Err(format!(
                "linha {}: esperado cabeçalho `[[waiver]]` antes de `{}`",
                line_no, clean
            ));
        };
        let Some((k, v)) = clean.split_once('=') else {
            return Err(format!(
                "linha {}: esperado `chave = \"valor\"` em `{}`",
                line_no, clean
            ));
        };
        let key = k.trim();
        let val = parse_quoted_toml_str(v, line_no)?;
        match key {
            "method" => builder.method = Some(val),
            "policy_id" => builder.policy_id = Some(val),
            "field" => builder.field = Some(val),
            "reason" => builder.reason = Some(val),
            "owner" => builder.owner = Some(val),
            "expires" => builder.expires = Some(val),
            other => {
                return Err(format!(
                    "linha {}: chave desconhecida `{}` em `[[waiver]]`",
                    line_no, other
                ))
            }
        }
    }

    if let Some(last) = current {
        out.push(last.build(out.len() + 1, today_days)?);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waiver_parses_valid_entries_and_rejects_expired_or_malformed() {
        let dir = std::env::temp_dir().join(format!("vexrs_waiver_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let valid = dir.join("valid.toml");
        std::fs::write(
            &valid,
            r#"
# Waivers aprovados
[[waiver]]
method = "app.api.notes.v1.NotesService/DeleteNote"
field = "min_role"
reason = "Migração planejada para v2"
owner = "@sec-team"
expires = "2099-12-31"
"#,
        )
        .unwrap();
        let ws = load_waivers(&valid).unwrap();
        assert_eq!(ws.len(), 1);
        assert_eq!(ws[0].owner, "@sec-team");

        let expired = dir.join("expired.toml");
        std::fs::write(
            &expired,
            r#"
[[waiver]]
method = "app.api.notes.v1.NotesService/DeleteNote"
reason = "Antigo"
owner = "@sec-team"
expires = "2020-01-01"
"#,
        )
        .unwrap();
        let err_exp = load_waivers(&expired).unwrap_err();
        assert!(err_exp.contains("expirado"), "{}", err_exp);

        let missing_owner = dir.join("bad.toml");
        std::fs::write(
            &missing_owner,
            r#"
[[waiver]]
method = "app.api.notes.v1.NotesService/DeleteNote"
reason = "Sem dono"
"#,
        )
        .unwrap();
        assert!(load_waivers(&missing_owner).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
