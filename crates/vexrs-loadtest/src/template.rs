//! Substituição de marcadores nos corpos JSON dos passos.
//!
//! - `${vu}`: índice do usuário virtual
//! - `${seq}`: contador da chamada deste usuário
//! - `${uuid}`: identificador aleatório de 32 hex
//! - `${env:NOME}`: variável de ambiente (resolvida **antes** da execução)

use serde_json::Value;

use crate::Result;

/// Gerador xorshift64* (suficiente para jitter e identificadores; não é criptográfico).
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniforme em `[lo, hi]`.
    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        if hi <= lo {
            return lo;
        }
        lo + self.next_u64() % (hi - lo + 1)
    }
}

pub fn contains_runtime_markers(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains("${vu}") || s.contains("${seq}") || s.contains("${uuid}"),
        Value::Array(a) => a.iter().any(contains_runtime_markers),
        Value::Object(o) => o.values().any(contains_runtime_markers),
        _ => false,
    }
}

/// Resolve `${env:NOME}` uma vez. Falha se a variável não existir.
pub fn resolve_env(v: &Value) -> Result<Value> {
    Ok(match v {
        Value::String(s) => Value::String(resolve_env_str(s)?),
        Value::Array(a) => Value::Array(a.iter().map(resolve_env).collect::<Result<_>>()?),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| Ok((k.clone(), resolve_env(v)?)))
                .collect::<Result<_>>()?,
        ),
        other => other.clone(),
    })
}

fn resolve_env_str(s: &str) -> Result<String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("${env:") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 6..];
        let end = after
            .find('}')
            .ok_or_else(|| "marcador `${env:` sem `}`".to_string())?;
        let name = &after[..end];
        let value = std::env::var(name).map_err(|_| {
            format!(
                "a variável de ambiente `{name}` (usada em `${{env:{name}}}`) não está definida"
            )
        })?;
        out.push_str(&value);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Substitui `${vu}`, `${seq}` e `${uuid}` para uma chamada.
pub fn render(v: &Value, vu: u32, seq: u64, rng: &mut Rng) -> Value {
    match v {
        Value::String(s) => {
            if !s.contains("${") {
                return Value::String(s.clone());
            }
            let mut out = s
                .replace("${vu}", &vu.to_string())
                .replace("${seq}", &seq.to_string());
            while out.contains("${uuid}") {
                let id = format!("{:016x}{:016x}", rng.next_u64(), rng.next_u64());
                out = out.replacen("${uuid}", &id, 1);
            }
            Value::String(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(|x| render(x, vu, seq, rng)).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| (k.clone(), render(x, vu, seq, rng)))
                .collect(),
        ),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn renders_vu_seq_and_unique_uuids() {
        let mut rng = Rng::new(42);
        let body = json!({"title": "nota-${vu}-${seq}", "ids": ["${uuid}", "${uuid}"], "n": 3});
        let out = render(&body, 7, 12, &mut rng);
        assert_eq!(out["title"], "nota-7-12");
        assert_eq!(out["n"], 3);
        let a = out["ids"][0].as_str().expect("str");
        let b = out["ids"][1].as_str().expect("str");
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
    }

    #[test]
    fn detects_runtime_markers_but_not_env() {
        assert!(contains_runtime_markers(&json!({"a": ["x-${seq}"]})));
        assert!(!contains_runtime_markers(&json!({"a": "${env:HOME}"})));
        assert!(!contains_runtime_markers(&json!({"a": 1})));
    }

    #[test]
    fn env_markers_resolve_or_fail_loudly() {
        let err = resolve_env(&json!({"a": "${env:VEXRS_LT_NOT_SET_XYZ}"})).unwrap_err();
        assert!(err.contains("VEXRS_LT_NOT_SET_XYZ"));
        let ok = resolve_env(&json!({"a": "sem marcador"})).expect("ok");
        assert_eq!(ok["a"], "sem marcador");
    }

    #[test]
    fn rng_range_is_bounded_and_varies() {
        let mut rng = Rng::new(1);
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..200 {
            let v = rng.range(10, 20);
            assert!((10..=20).contains(&v));
            seen.insert(v);
        }
        assert!(seen.len() > 5);
        assert_eq!(rng.range(5, 5), 5);
    }
}
