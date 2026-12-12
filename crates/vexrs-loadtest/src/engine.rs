//! Motor de carga: usuários virtuais em modelo fechado (cada um com persona, jornada e
//! pausas de "pensar"), classificação de resultados e medição por nível.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use tokio::time::{sleep, sleep_until, timeout, Instant};

use crate::code::{classify, Outcome, ViolationKind};
use crate::config::Idempotency;
use crate::conn::Conn;
use crate::cred::PersonaRt;
use crate::prepare::{encode_frame, Prepared, StepRt};
use crate::safety::Level;
use crate::stats::LevelAcc;
use crate::template::{self, Rng};
use crate::wire::{self, Parsed, H_IDEMPOTENCY};

const NOT_MEASURING: usize = usize::MAX;

struct Shared {
    prep: Arc<Prepared>,
    active: AtomicU32,
    level: AtomicUsize,
    stop: AtomicBool,
    acc: Mutex<Vec<LevelAcc>>,
}

impl Shared {
    fn record(&self, f: impl FnOnce(&mut LevelAcc)) {
        let idx = self.level.load(Ordering::Relaxed);
        if idx == NOT_MEASURING {
            return;
        }
        if let Ok(mut guard) = self.acc.lock() {
            if let Some(acc) = guard.get_mut(idx) {
                f(acc);
            }
        }
    }
}

#[derive(Debug)]
enum CallErr {
    Transport,
    Timeout(u64),
}

fn build_request(
    prep: &Prepared,
    persona: &PersonaRt,
    step: &StepRt,
    frame: Bytes,
    idem_key: Option<&str>,
) -> Option<Request<Full<Bytes>>> {
    let authority = prep.target.authority();
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{authority}{}", step.path))
        .header(
            "content-type",
            if prep.grpc_web {
                "application/grpc-web"
            } else {
                "application/grpc"
            },
        )
        .header(
            "user-agent",
            concat!("vexrs-loadtest/", env!("CARGO_PKG_VERSION")),
        );
    if prep.grpc_web {
        b = b.header("x-grpc-web", "1").header("host", authority);
    } else {
        b = b.header("te", "trailers");
    }
    for (name, value) in &persona.headers {
        b = b.header(name.clone(), value.clone());
    }
    if let Some(key) = idem_key {
        b = b.header(H_IDEMPOTENCY, key);
    }
    b.body(Full::new(frame)).ok()
}

async fn call(
    sh: &Shared,
    conn: &mut Option<Conn>,
    persona: &PersonaRt,
    step: &StepRt,
    frame: Bytes,
    idem_key: Option<&str>,
) -> Result<(Parsed, u64), CallErr> {
    let limit = Duration::from_millis(sh.prep.cfg.target.request_timeout_ms);
    if conn.as_ref().is_none_or(Conn::is_closed) {
        *conn = None;
        match timeout(limit, Conn::connect(sh.prep.addr, sh.prep.grpc_web)).await {
            Ok(Ok(c)) => *conn = Some(c),
            _ => return Err(CallErr::Transport),
        }
    }
    let Some(req) = build_request(&sh.prep, persona, step, frame, idem_key) else {
        return Err(CallErr::Transport);
    };
    let Some(c) = conn.as_mut() else {
        return Err(CallErr::Transport);
    };
    let grpc_web = sh.prep.grpc_web;
    let t0 = Instant::now();
    let fut = async {
        let resp = c.send(req).await?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let collected = resp.into_body().collect().await?;
        let trailers = collected.trailers().cloned();
        let body = collected.to_bytes();
        Ok::<_, hyper::Error>(wire::parse_response(
            grpc_web,
            status,
            &headers,
            trailers.as_ref(),
            &body,
        ))
    };
    match timeout(limit, fut).await {
        Err(_) => {
            *conn = None;
            Err(CallErr::Timeout(t0.elapsed().as_micros() as u64))
        }
        Ok(Err(_)) => {
            *conn = None;
            Err(CallErr::Transport)
        }
        Ok(Ok(parsed)) => Ok((parsed, t0.elapsed().as_micros() as u64)),
    }
}

/// (latência válida, resultado classificado, resposta trouxe replay)
fn outcome_of(step: &StepRt, res: &Result<(Parsed, u64), CallErr>) -> (Option<u64>, Outcome, bool) {
    match res {
        Ok((p, us)) => {
            if !p.has_grpc_status {
                (
                    Some(*us),
                    Outcome::Unexpected("sem_grpc_status".into()),
                    p.replay,
                )
            } else {
                (Some(*us), classify(step.expect, p.code), p.replay)
            }
        }
        Err(CallErr::Transport) => (None, Outcome::Transport, false),
        Err(CallErr::Timeout(us)) => (Some(*us), Outcome::Timeout, false),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_step(
    sh: &Shared,
    conn: &mut Option<Conn>,
    persona: &PersonaRt,
    step: &StepRt,
    vu: u32,
    seq: u64,
    rng: &mut Rng,
) {
    let frame = match &step.static_frame {
        Some(f) => f.clone(),
        None => {
            let rendered = template::render(&step.body, vu, seq, rng);
            match encode_frame(&step.input, &rendered) {
                Ok(f) => f,
                Err(_) => {
                    sh.record(|a| {
                        a.record(
                            &step.method,
                            None,
                            &Outcome::Unexpected("corpo_invalido".into()),
                        )
                    });
                    return;
                }
            }
        }
    };
    let key = (step.idempotency != Idempotency::None)
        .then(|| format!("lt{:x}-{:x}-{:x}", sh.prep.run_id & 0xffff_ffff, vu, seq));

    let first = call(sh, conn, persona, step, frame.clone(), key.as_deref()).await;
    let (us, outcome, _) = outcome_of(step, &first);
    sh.record(|a| a.record(&step.method, us, &outcome));

    if step.idempotency == Idempotency::Replay && outcome == Outcome::Ok {
        let second = call(sh, conn, persona, step, frame, key.as_deref()).await;
        let (us2, mut out2, replayed) = outcome_of(step, &second);
        let hit = out2 == Outcome::Ok && replayed;
        if out2 == Outcome::Ok && !replayed {
            out2 = Outcome::Violation(ViolationKind::ReplayMiss);
        }
        sh.record(|a| {
            a.record(&step.method, us2, &out2);
            if hit {
                a.record_replay_hit(&step.method);
            }
        });
    }
}

async fn vu_main(id: u32, sh: Arc<Shared>) {
    let prep = Arc::clone(&sh.prep);
    let persona_idx = prep.persona_for(id);
    let persona = &prep.personas[persona_idx];
    let allowed = prep.journeys_for(persona_idx);
    if allowed.is_empty() {
        return;
    }
    let total_weight: u64 = allowed
        .iter()
        .map(|&i| prep.journeys[i].weight as u64)
        .sum();
    let mut rng = Rng::new(prep.run_id ^ (id as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let mut conn: Option<Conn> = None;
    let mut seq = 0u64;
    let mut started = false;

    loop {
        if sh.stop.load(Ordering::Relaxed) {
            return;
        }
        if id >= sh.active.load(Ordering::Relaxed) {
            sleep(Duration::from_millis(50)).await;
            continue;
        }
        if !started {
            started = true;
            // Evita que todos os usuários recém-ativados disparem no mesmo instante.
            sleep(Duration::from_millis(rng.range(0, 500))).await;
        }
        let mut pick = rng.range(0, total_weight.saturating_sub(1));
        let mut chosen = allowed[0];
        for &i in &allowed {
            let w = prep.journeys[i].weight as u64;
            if pick < w {
                chosen = i;
                break;
            }
            pick -= w;
        }
        let journey = &prep.journeys[chosen];
        for step in &journey.steps {
            if sh.stop.load(Ordering::Relaxed) {
                return;
            }
            seq += 1;
            run_step(&sh, &mut conn, persona, step, id, seq, &mut rng).await;

            let think = rng.range(journey.think.0, journey.think.1);
            let due = Instant::now() + Duration::from_millis(think);
            sleep_until(due).await;
            let lag = Instant::now().saturating_duration_since(due);
            sh.record(|a| a.record_lag(lag.as_micros() as u64));
        }
    }
}

/// Dorme `d`, acordando a cada 100 ms para checar interrupção. `false` se interrompido.
async fn nap(d: Duration, interrupt: &AtomicBool) -> bool {
    let end = Instant::now() + d;
    loop {
        if interrupt.load(Ordering::Relaxed) {
            return false;
        }
        let now = Instant::now();
        if now >= end {
            return true;
        }
        sleep((end - now).min(Duration::from_millis(100))).await;
    }
}

pub struct RunOutput {
    pub levels: Vec<LevelAcc>,
    pub interrupted: bool,
}

/// Executa os níveis em sequência. `progress` recebe mensagens para o operador.
pub async fn run(
    prep: Arc<Prepared>,
    levels: &[Level],
    interrupt: Arc<AtomicBool>,
    progress: &(dyn Fn(String) + Send + Sync),
) -> RunOutput {
    let shared = Arc::new(Shared {
        prep,
        active: AtomicU32::new(0),
        level: AtomicUsize::new(NOT_MEASURING),
        stop: AtomicBool::new(false),
        acc: Mutex::new(levels.iter().map(|l| LevelAcc::new(l.users)).collect()),
    });
    let max_users = levels.iter().map(|l| l.users).max().unwrap_or(0);
    let handles: Vec<_> = (0..max_users)
        .map(|id| tokio::spawn(vu_main(id, Arc::clone(&shared))))
        .collect();
    let aborts: Vec<_> = handles.iter().map(|h| h.abort_handle()).collect();

    let mut interrupted = false;
    'levels: for (i, lvl) in levels.iter().enumerate() {
        shared.level.store(NOT_MEASURING, Ordering::Relaxed);
        let prev = shared.active.load(Ordering::Relaxed);
        if lvl.users > prev && lvl.ramp_secs > 0 {
            progress(format!(
                "nível {}/{}: subindo de {prev} para {} usuários em {}s (não medido)",
                i + 1,
                levels.len(),
                lvl.users,
                lvl.ramp_secs
            ));
            let steps = lvl.ramp_secs * 10;
            for s in 1..=steps {
                let target = prev as u64 + (lvl.users - prev) as u64 * s / steps;
                shared.active.store(target as u32, Ordering::Relaxed);
                if !nap(Duration::from_millis(100), &interrupt).await {
                    interrupted = true;
                    break 'levels;
                }
            }
        }
        shared.active.store(lvl.users, Ordering::Relaxed);
        progress(format!(
            "nível {}/{}: {} usuários, medindo por {}s",
            i + 1,
            levels.len(),
            lvl.users,
            lvl.measure_secs
        ));
        shared.level.store(i, Ordering::Relaxed);
        let t0 = Instant::now();
        let completed = nap(Duration::from_secs(lvl.measure_secs), &interrupt).await;
        shared.level.store(NOT_MEASURING, Ordering::Relaxed);
        if let Ok(mut guard) = shared.acc.lock() {
            if let Some(a) = guard.get_mut(i) {
                a.elapsed_secs = t0.elapsed().as_secs_f64();
            }
        }
        if !completed {
            interrupted = true;
            break;
        }
    }

    shared.stop.store(true, Ordering::Relaxed);
    let _ = timeout(Duration::from_secs(5), async {
        for h in handles {
            let _ = h.await;
        }
    })
    .await;
    for a in aborts {
        a.abort();
    }

    let mut collected = match shared.acc.lock() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    };
    // Níveis que não chegaram a ser medidos (interrupção) saem do relatório.
    collected.retain(|a| a.counters.total() > 0 || a.elapsed_secs > 0.0);
    RunOutput {
        levels: collected,
        interrupted,
    }
}
