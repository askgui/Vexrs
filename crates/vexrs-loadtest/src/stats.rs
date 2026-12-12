//! Histograma de latência e acumuladores por nível de carga.

use std::collections::BTreeMap;

use crate::code::{Outcome, ViolationKind};

const SUB_BITS: u32 = 6; // 64 sub-buckets por potência de dois (erro ≤ ~1,6%)
const SUB: u64 = 1 << SUB_BITS;
const MAX_MSB: u32 = 40; // ~12 dias em µs
const BUCKETS: usize = (SUB as usize) * (MAX_MSB as usize - SUB_BITS as usize + 2);

/// Histograma log-linear de valores em microssegundos (memória fixa).
#[derive(Clone)]
pub struct Hist {
    buckets: Vec<u64>,
    count: u64,
    max: u64,
}

impl Default for Hist {
    fn default() -> Self {
        Hist {
            buckets: vec![0; BUCKETS],
            count: 0,
            max: 0,
        }
    }
}

fn index_of(v: u64) -> usize {
    if v < SUB {
        return v as usize;
    }
    let msb = (63 - v.leading_zeros()).min(MAX_MSB);
    let v = v.min((1u64 << (MAX_MSB + 1)) - 1);
    let sub = (v >> (msb - SUB_BITS)) & (SUB - 1);
    (SUB as usize) + ((msb - SUB_BITS) as usize) * (SUB as usize) + sub as usize
}

fn lower_bound(idx: usize) -> u64 {
    if idx < SUB as usize {
        return idx as u64;
    }
    let rel = idx - SUB as usize;
    let msb = (rel / SUB as usize) as u32 + SUB_BITS;
    let sub = (rel % SUB as usize) as u64;
    (SUB + sub) << (msb - SUB_BITS)
}

impl Hist {
    pub fn record(&mut self, micros: u64) {
        self.buckets[index_of(micros)] += 1;
        self.count += 1;
        self.max = self.max.max(micros);
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn max(&self) -> u64 {
        self.max
    }

    /// Quantil `q` em `[0, 1]`, em µs (limite inferior do bucket; 0 se vazio).
    pub fn quantile(&self, q: f64) -> u64 {
        if self.count == 0 {
            return 0;
        }
        let rank = ((q.clamp(0.0, 1.0) * self.count as f64).ceil() as u64).max(1);
        let mut seen = 0u64;
        for (i, &c) in self.buckets.iter().enumerate() {
            seen += c;
            if seen >= rank {
                return lower_bound(i).min(self.max);
            }
        }
        self.max
    }

    pub fn merge(&mut self, other: &Hist) {
        for (a, b) in self.buckets.iter_mut().zip(&other.buckets) {
            *a += b;
        }
        self.count += other.count;
        self.max = self.max.max(other.max);
    }
}

/// Contadores de resultados classificados.
#[derive(Default, Clone, Debug)]
pub struct Counters {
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

impl Counters {
    pub fn total(&self) -> u64 {
        self.ok
            + self.expected_denial
            + self.shed
            + self.contention
            + self.unexpected
            + self.transport
            + self.timeout
            + self.violations
    }

    pub fn errors(&self) -> u64 {
        self.shed + self.contention + self.unexpected + self.transport + self.timeout
    }

    fn add(&mut self, o: &Outcome) {
        match o {
            Outcome::Ok => self.ok += 1,
            Outcome::ExpectedDenial => self.expected_denial += 1,
            Outcome::Shed => self.shed += 1,
            Outcome::Contention => self.contention += 1,
            Outcome::Unexpected(_) => self.unexpected += 1,
            Outcome::Transport => self.transport += 1,
            Outcome::Timeout => self.timeout += 1,
            Outcome::Violation(_) => self.violations += 1,
        }
    }
}

#[derive(Default, Clone)]
pub struct MethodAcc {
    pub hist: Hist,
    pub counters: Counters,
    pub unexpected_by_status: BTreeMap<String, u64>,
}

const MAX_VIOLATION_SAMPLES: usize = 8;

/// Tudo o que é medido em um nível de carga.
#[derive(Clone)]
pub struct LevelAcc {
    pub users: u32,
    pub hist: Hist,
    pub lag: Hist,
    pub counters: Counters,
    pub methods: BTreeMap<String, MethodAcc>,
    pub violations_by_kind: BTreeMap<&'static str, u64>,
    pub violation_samples: Vec<String>,
    pub elapsed_secs: f64,
}

impl LevelAcc {
    pub fn new(users: u32) -> Self {
        LevelAcc {
            users,
            hist: Hist::default(),
            lag: Hist::default(),
            counters: Counters::default(),
            methods: BTreeMap::new(),
            violations_by_kind: BTreeMap::new(),
            violation_samples: Vec::new(),
            elapsed_secs: 0.0,
        }
    }

    /// Registra uma chamada. `micros = None` quando não há latência válida (falha de conexão).
    pub fn record(&mut self, method: &str, micros: Option<u64>, outcome: &Outcome) {
        let m = self.methods.entry(method.to_string()).or_default();
        if let Some(us) = micros {
            self.hist.record(us);
            m.hist.record(us);
        }
        self.counters.add(outcome);
        m.counters.add(outcome);
        match outcome {
            Outcome::Unexpected(status) => {
                *m.unexpected_by_status.entry(status.clone()).or_insert(0) += 1;
            }
            Outcome::Violation(kind) => {
                *self.violations_by_kind.entry(kind.as_str()).or_insert(0) += 1;
                let sample = format!("{method}: {}", kind.describe());
                if self.violation_samples.len() < MAX_VIOLATION_SAMPLES
                    && !self.violation_samples.contains(&sample)
                {
                    self.violation_samples.push(sample);
                }
            }
            _ => {}
        }
    }

    pub fn record_replay_hit(&mut self, method: &str) {
        self.counters.replay_hits += 1;
        self.methods
            .entry(method.to_string())
            .or_default()
            .counters
            .replay_hits += 1;
    }

    pub fn record_lag(&mut self, micros: u64) {
        self.lag.record(micros);
    }
}

pub fn violation_kind_label(kind: ViolationKind) -> &'static str {
    kind.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantiles_are_close_to_exact_values() {
        let mut h = Hist::default();
        for v in 1..=10_000u64 {
            h.record(v * 100); // 100µs .. 1s
        }
        let p50 = h.quantile(0.50) as f64;
        let p99 = h.quantile(0.99) as f64;
        assert!((p50 - 500_000.0).abs() / 500_000.0 < 0.02, "p50={p50}");
        assert!((p99 - 990_000.0).abs() / 990_000.0 < 0.02, "p99={p99}");
        assert_eq!(h.count(), 10_000);
        assert_eq!(h.max(), 1_000_000);
    }

    #[test]
    fn small_values_are_exact_and_empty_is_zero() {
        let mut h = Hist::default();
        assert_eq!(h.quantile(0.95), 0);
        h.record(7);
        h.record(7);
        assert_eq!(h.quantile(0.5), 7);
    }

    #[test]
    fn extreme_values_do_not_panic() {
        let mut h = Hist::default();
        h.record(u64::MAX);
        h.record(0);
        assert_eq!(h.count(), 2);
    }

    #[test]
    fn merge_adds_counts() {
        let mut a = Hist::default();
        let mut b = Hist::default();
        a.record(1_000);
        b.record(2_000);
        a.merge(&b);
        assert_eq!(a.count(), 2);
        assert_eq!(a.max(), 2_000);
    }

    #[test]
    fn level_accumulator_separates_violations_from_errors() {
        let mut l = LevelAcc::new(10);
        l.record("a.B/C", Some(1_000), &Outcome::Ok);
        l.record("a.B/C", Some(1_000), &Outcome::Shed);
        l.record(
            "a.B/C",
            Some(1_000),
            &Outcome::Violation(ViolationKind::DeniedAccessSucceeded),
        );
        l.record("a.B/C", None, &Outcome::Transport);
        assert_eq!(l.counters.total(), 4);
        assert_eq!(l.counters.errors(), 2);
        assert_eq!(l.counters.violations, 1);
        assert_eq!(l.hist.count(), 3);
        assert_eq!(l.violation_samples.len(), 1);
        l.record(
            "a.B/C",
            Some(1_000),
            &Outcome::Violation(ViolationKind::DeniedAccessSucceeded),
        );
        assert_eq!(
            l.violation_samples.len(),
            1,
            "amostras repetidas são descartadas"
        );
        assert_eq!(l.counters.violations, 2);
    }
}
